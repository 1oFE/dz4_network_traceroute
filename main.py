import argparse
import ipaddress
import logging
import math
import os
import random
import re
import shutil
import socket
import sys
import time

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6TimeExceeded,
    IPv6,
)
from scapy.sendrecv import sr1

logging.getLogger("scapy.runtime").setLevel(logging.CRITICAL)
conf.verb = 0
conf.sniff_promisc = False


def parse_args():
    parser = argparse.ArgumentParser(prog="traceroute")
    parser.add_argument("-t", type=float, default=2.0)
    parser.add_argument("-p", type=int, default=None)
    parser.add_argument("-n", type=int, default=30)
    parser.add_argument("-v", action="store_true")
    parser.add_argument("ip_address")
    parser.add_argument("protocol", type=str.lower, choices=["tcp", "udp", "icmp"])
    args = parser.parse_args()

    try:
        target_ip = ipaddress.ip_address(args.ip_address)
    except ValueError:
        parser.error("Invalid IP address")
    if target_ip.is_unspecified:
        parser.error("Invalid IP address")

    if not math.isfinite(args.t) or args.t <= 0:
        parser.error("Timeout must be positive")
    if not (1 <= args.n <= 255):
        parser.error("Max hops must be between 1 and 255")

    port = args.p
    if port is None:
        if args.protocol == "tcp":
            port = 80
        elif args.protocol == "udp":
            port = 33434
    elif not (1 <= port <= 65535):
        parser.error("Invalid port")

    return target_ip, args.protocol, args.t, port, args.n, args.v


def make_packet(target_ip, protocol, ttl, port):
    icmp_id = (os.getpid() & 0xFFFF) or 1
    if target_ip.version == 4:
        base = IP(dst=str(target_ip), ttl=ttl)
        if protocol == "icmp":
            return base / ICMP(id=icmp_id, seq=ttl)
    else:
        base = IPv6(dst=str(target_ip), hlim=ttl)
        if protocol == "icmp":
            return base / ICMPv6EchoRequest(id=icmp_id, seq=ttl)

    sport = random.randint(49152, 65535)
    if protocol == "tcp":
        return base / TCP(sport=sport, dport=port, flags="S")
    return base / UDP(sport=sport, dport=port)


def is_target_reached(reply, target_ip, protocol):
    if target_ip.version == 6:
        if not reply.haslayer(IPv6):
            return False
        if reply.haslayer(ICMPv6TimeExceeded):
            return False
        reply_ip = reply[IPv6].src
    else:
        if not reply.haslayer(IP):
            return False
        if reply.haslayer(ICMP) and reply[ICMP].type == 11:
            return False
        reply_ip = reply[IP].src

    if ipaddress.ip_address(reply_ip) == target_ip:
        return True

    if protocol == "icmp":
        if target_ip.version == 4:
            return reply.haslayer(ICMP) and reply[ICMP].type == 0
        return reply.haslayer(ICMPv6EchoReply)

    if protocol == "tcp":
        has_icmp_error = (
            reply.haslayer(ICMP)
            or reply.haslayer(ICMPv6TimeExceeded)
            or reply.haslayer(ICMPv6DestUnreach)
        )
        if not has_icmp_error and reply.haslayer(TCP):
            flags = str(reply[TCP].flags)
            return "R" in flags or ("S" in flags and "A" in flags)
        return False

    if target_ip.version == 4:
        return reply.haslayer(ICMP) and reply[ICMP].type == 3 and reply[ICMP].code == 3
    return reply.haslayer(ICMPv6DestUnreach) and reply[ICMPv6DestUnreach].code == 4


def whois_query(server, query, timeout=2.0):
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall(query.encode("utf-8"))
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def build_rir_query(server, ip_str):
    lower_server = server.lower()
    if "arin" in lower_server:
        return f"n + {ip_str}\r\n"
    if "apnic" in lower_server:
        return f"-V Md5.5.7 {ip_str}\r\n"
    return f"{ip_str}\r\n"


def parse_as_number(text):
    matches = re.findall(
        r"^[ \t]*(?:OriginAS|origin6?|aut-num):[ \t]*(?:AS)?(\d+)",
        text,
        re.MULTILINE | re.IGNORECASE,
    )
    if matches:
        return f"AS{matches[-1]}"
    return None


def get_as_number(ip_str, as_cache=None, iana_cache=None):
    ip_obj = ipaddress.ip_address(ip_str)
    if not ip_obj.is_global:
        return "-"

    normalized_ip = str(ip_obj)
    if as_cache is not None and normalized_ip in as_cache:
        return as_cache[normalized_ip]

    iana_key = normalized_ip.split(".")[0] if ip_obj.version == 4 else None
    rir_server = iana_cache.get(iana_key) if iana_cache is not None and iana_key else None

    if not rir_server:
        iana_resp = whois_query("whois.iana.org", f"{normalized_ip}\r\n")
        if not iana_resp:
            if as_cache is not None:
                as_cache[normalized_ip] = "-"
            return "-"

        as_num = parse_as_number(iana_resp)
        if as_num:
            if as_cache is not None:
                as_cache[normalized_ip] = as_num
            return as_num

        refer_match = re.search(
            r"^(?:refer|whois):[ \t]*(\S+)",
            iana_resp,
            re.MULTILINE | re.IGNORECASE,
        )
        if not refer_match:
            if as_cache is not None:
                as_cache[normalized_ip] = "-"
            return "-"

        rir_server = refer_match.group(1)
        if iana_cache is not None and iana_key:
            iana_cache[iana_key] = rir_server

    rir_resp = whois_query(rir_server, build_rir_query(rir_server, normalized_ip))
    as_num = parse_as_number(rir_resp)
    if not as_num:
        radb_resp = whois_query("whois.radb.net", f"{normalized_ip}\r\n")
        as_num = parse_as_number(radb_resp)
    result = as_num if as_num else "-"
    if as_cache is not None:
        as_cache[normalized_ip] = result
    return result


def run_traceroute(target_ip, protocol, timeout, port, max_hops, show_as=False):
    as_cache = {}
    iana_cache = {}
    for ttl in range(1, max_hops + 1):
        pkt = make_packet(target_ip, protocol, ttl, port)
        start = time.perf_counter()
        try:
            reply = sr1(pkt, timeout=timeout, verbose=0, chainCC=True, chainEX=True)
        except OSError as err:
            print(f"Network error: {err}", file=sys.stderr)
            sys.exit(1)
        elapsed_ms = (time.perf_counter() - start) * 1000

        if reply is None:
            print(f"{ttl} *")
            continue

        if getattr(pkt, "sent_time", None) is not None and getattr(reply, "time", None) is not None:
            rtt_ms = (float(reply.time) - float(pkt.sent_time)) * 1000
            if rtt_ms >= 0:
                elapsed_ms = rtt_ms

        reply_ip = reply[IPv6].src if target_ip.version == 6 else reply[IP].src
        if show_as:
            as_num = get_as_number(reply_ip, as_cache, iana_cache)
            print(f"{ttl} {reply_ip} {elapsed_ms:.2f} ms {as_num}")
        else:
            print(f"{ttl} {reply_ip} {elapsed_ms:.2f} ms")

        if is_target_reached(reply, target_ip, protocol):
            break


def check_route(target_ip):
    family = socket.AF_INET6 if target_ip.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((str(target_ip), 80))
    except OSError as err:
        print(f"Network error: {err}", file=sys.stderr)
        sys.exit(1)


def ensure_privileges():
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return

    try:
        if hasattr(socket, "AF_PACKET"):
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.close()
        return
    except PermissionError:
        pass
    except OSError:
        return

    sudo_path = shutil.which("sudo")
    if sudo_path is None:
        print("Permission error: root privileges are required for raw sockets", file=sys.stderr)
        sys.exit(1)

    try:
        os.execv(
            sudo_path,
            [sudo_path, sys.executable, "-B", os.path.abspath(__file__), *sys.argv[1:]],
        )
    except OSError as err:
        print(f"Permission error: failed to run sudo: {err}", file=sys.stderr)
        sys.exit(1)


def main():
    try:
        target_ip, protocol, timeout, port, max_hops, show_as = parse_args()
        ensure_privileges()
        check_route(target_ip)
        run_traceroute(target_ip, protocol, timeout, port, max_hops, show_as)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
