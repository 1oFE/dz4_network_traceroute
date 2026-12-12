#!/usr/bin/env python3
import argparse
import functools
import ipaddress
import logging
import os
import random
import re
import socket
import sys

logging.getLogger("scapy.runtime").setLevel(logging.CRITICAL)

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.sendrecv import sr

DEFAULT_PORTS = {"tcp": 80, "udp": 33434, "icmp": None}


def parse_args():
    parser = argparse.ArgumentParser(prog="traceroute")
    parser.add_argument("-t", type=float, default=2.0, help="таймаут, с")
    parser.add_argument("-p", type=int, help="порт для tcp/udp")
    parser.add_argument("-n", type=int, default=30, help="максимум запросов")
    parser.add_argument("-v", action="store_true", help="показывать номер AS")
    parser.add_argument("ip_address", type=ipaddress.ip_address)
    parser.add_argument("protocol", type=str.lower, choices=DEFAULT_PORTS)
    return parser.parse_args()


def make_packet(target, protocol, ttl, port):
    icmp_id = os.getpid() & 0xFFFF
    if target.version == 4:
        ip = IP(dst=str(target), ttl=ttl)
        echo = ICMP(id=icmp_id, seq=ttl)
    else:
        ip = IPv6(dst=str(target), hlim=ttl)
        echo = ICMPv6EchoRequest(id=icmp_id, seq=ttl)

    if protocol == "icmp":
        return ip / echo

    sport = random.randint(49152, 65535)
    if protocol == "tcp":
        return ip / TCP(sport=sport, dport=port, flags="S")
    return ip / UDP(sport=sport, dport=port)


def whois(server, query):
    try:
        with socket.create_connection((server, 43), timeout=2) as sock:
            sock.sendall(f"{query}\r\n".encode())
            with sock.makefile(encoding="utf-8", errors="ignore") as response:
                return response.read()
    except OSError:
        return ""


def find_origin(text):
    found = re.findall(
        r"^(?:OriginAS|origin6?|aut-num):[ \t]*(?:AS)?(\d+)",
        text,
        re.MULTILINE | re.IGNORECASE,
    )
    return f"AS{found[-1]}" if found else None


@functools.lru_cache
def get_as_number(ip):
    if not ipaddress.ip_address(ip).is_global:
        return "-"

    refer = re.search(r"^(?:refer|whois):[ \t]*(\S+)", whois("whois.iana.org", ip), re.MULTILINE)
    origin = None
    if refer:
        server = refer[1]
        if "arin" in server:
            query = f"n + {ip}"
        elif "apnic" in server:
            query = f"-V Md5.5.7 {ip}"
        else:
            query = ip
        origin = find_origin(whois(server, query))

    # У регистратора origin может отсутствовать, тогда спрашиваем RADb
    return origin or find_origin(whois("whois.radb.net", ip)) or "-"


def check_route(target):
    # connect() на UDP ничего не отправляет, но сразу падает, если маршрута нет
    family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.connect((str(target), 53))


def traceroute(target, protocol, timeout, port, max_hops, show_as):
    for ttl in range(1, max_hops + 1):
        packet = make_packet(target, protocol, ttl, port)
        answered, _ = sr(packet, timeout=timeout, verbose=0, chainCC=True)

        if not answered:
            print(f"{ttl} *", flush=True)
            continue

        query, reply = answered[0]
        rtt = (reply.time - query.sent_time) * 1000
        line = f"{ttl} {reply.src} {rtt:.2f} ms"
        if show_as:
            line += f" {get_as_number(reply.src)}"
        print(line, flush=True)

        if ipaddress.ip_address(reply.src) == target:
            break


def main():
    args = parse_args()
    try:
        check_route(args.ip_address)
    except OSError as err:
        sys.exit(f"Сетевая ошибка: {err}")
    # Для raw-сокетов нужен root: перезапускаемся через sudo тем же Python
    if os.name == "posix" and os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])
    port = args.p or DEFAULT_PORTS[args.protocol]
    try:
        traceroute(args.ip_address, args.protocol, args.t, port, args.n, args.v)
    except PermissionError:
        sys.exit("Нужны права администратора")
    except OSError as err:
        sys.exit(f"Сетевая ошибка: {err}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
