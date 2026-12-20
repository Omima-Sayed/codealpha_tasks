#!/usr/bin/env python3
"""
sniffer.py - a small command line network sniffer built on Scapy.

It captures packets from a network interface (or reads them from a .pcap file)
and prints a decoded summary of each one: Ethernet, IP, TCP / UDP, ICMP, ARP,
plus a readable preview of HTTP and DNS payloads. When it stops it prints how
many packets of each protocol it saw.

CodeAlpha cyber security internship - Task 1 (Basic Network Sniffer).

Run it only on a network you own or have written permission to test.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (
        ARP,
        DNS,
        DNSQR,
        DNSRR,
        ICMP,
        IP,
        IPv6,
        TCP,
        UDP,
        Ether,
        Raw,
        conf,
        get_if_list,
        sniff,
        wrpcap,
    )
    from scapy.error import Scapy_Exception
except ImportError:  # only happens when scapy is missing
    sys.exit("scapy is not installed. Install it with:  pip install -r requirements.txt")


# --- small lookup tables and constants ---------------------------------------

# IP protocol numbers -> names (only the ones worth naming in a demo capture).
IP_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}

# The single letters Scapy uses inside TCP.flags, mapped to full names.
TCP_FLAGS = (
    ("F", "FIN"),
    ("S", "SYN"),
    ("R", "RST"),
    ("P", "PSH"),
    ("A", "ACK"),
    ("U", "URG"),
    ("E", "ECE"),
    ("C", "CWR"),
)

# ICMP type numbers -> names.
ICMP_TYPES = {
    0: "echo reply",
    3: "destination unreachable",
    5: "redirect",
    8: "echo request",
    11: "time exceeded",
    13: "timestamp request",
    14: "timestamp reply",
}

# DNS record type numbers -> names.
DNS_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
}

# Ports and payload starts that we treat as HTTP.
HTTP_PORTS = {80, 8080, 8000, 8888}
HTTP_STARTS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"HTTP/1.")

PREVIEW_CHARS = 120      # how much of a payload we print on one line
HEXDUMP_BYTES = 96       # how much of a payload we dump in --verbose
RULE = "-" * 62


# --- formatting helpers ------------------------------------------------------

def layer_line(label: str, text: str) -> str:
    """Return one decoded layer line with a fixed label column."""
    return f"  {label:<10} {text}"


def ip_protocol_name(number: int) -> str:
    """Return a readable name for an IP protocol number."""
    return IP_PROTOCOLS.get(number, f"protocol {number}")


def format_tcp_flags(flags) -> str:
    """Turn Scapy's compact flag string (e.g. 'SA') into 'SYN,ACK'."""
    raw = str(flags)
    names = [full for short, full in TCP_FLAGS if short in raw]
    return ",".join(names) if names else "none"


def clean_payload(data: bytes, limit: int = PREVIEW_CHARS) -> str:
    """Turn raw bytes into one readable line: no control characters, no newlines."""
    text = data.decode("utf-8", errors="replace")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    if len(text) > limit:
        return text[:limit] + "..."
    return text


def is_mostly_printable(data: bytes, threshold: float = 0.85) -> bool:
    """True when a payload is text enough to print as a preview."""
    if not data:
        return False
    printable = sum(1 for byte in data if 32 <= byte < 127 or byte in (9, 10, 13))
    return printable / len(data) >= threshold


def hex_dump(data: bytes, limit: int = HEXDUMP_BYTES) -> list[str]:
    """Return a short hex dump, 16 bytes per line, offset on the left."""
    lines = []
    for offset in range(0, min(len(data), limit), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"    {offset:04x}  {hex_part:<47}  {ascii_part}")
    return lines


def payload_bytes(pkt) -> bytes:
    """Return the payload bytes carried after the TCP / UDP header, if any."""
    if pkt.haslayer(Raw):
        return bytes(pkt[Raw].load)
    return b""


# --- protocol decoders -------------------------------------------------------

def looks_like_http(pkt) -> bool:
    """True when a TCP packet carries HTTP, judged by port or by its first bytes."""
    if not pkt.haslayer(TCP):
        return False
    tcp = pkt[TCP]
    data = payload_bytes(pkt)
    if not data:
        return False
    if tcp.sport in HTTP_PORTS or tcp.dport in HTTP_PORTS:
        return True
    return data.startswith(HTTP_STARTS)


def dns_records(value) -> list:
    """Return the DNS records in a field as a plain list.

    Newer Scapy versions hand back a list for dns.qd / dns.an, older ones hand
    back one record whose .payload chains to the next. This flattens both.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    records = []
    record = value
    while record is not None and hasattr(record, "rrname"):
        records.append(record)
        following = record.payload
        record = following if isinstance(following, DNSRR) else None
    return records


def describe_dns(pkt) -> list[str]:
    """Describe a DNS query or response (question, rcode, and the first answers)."""
    dns = pkt[DNS]
    questions = dns_records(dns.qd)

    if questions and hasattr(questions[0], "qname"):
        question = questions[0]
        qname = question.qname.decode("utf-8", errors="replace").rstrip(".")
        qtype = DNS_TYPES.get(question.qtype, str(question.qtype))
        asked = f"{qname} {qtype}"
    else:
        asked = "no question section"

    if dns.qr == 0:
        return [layer_line("DNS", f"{asked}  (query)")]

    answers = []
    for record in dns_records(dns.an)[:4]:
        name = record.rrname.decode("utf-8", errors="replace").rstrip(".")
        rtype = DNS_TYPES.get(record.type, str(record.type))
        answers.append(f"{name} {rtype} {record.rdata}")
    detail = "; ".join(answers) if answers else "no answer records"

    return [
        layer_line("DNS", f"{asked}  (response)"),
        layer_line("DNS", f"rcode={dns.rcode} answers={dns.ancount}: {detail}"),
    ]


def describe_icmp(pkt) -> list[str]:
    """Describe an ICMP message by type and code."""
    icmp = pkt[ICMP]
    name = ICMP_TYPES.get(icmp.type, "unknown type")
    return [layer_line("ICMP", f"{name} (type={icmp.type} code={icmp.code})")]


def describe_packet(pkt, verbose: bool = False) -> list[str]:
    """Decode one packet and return the lines to print for it."""
    lines = []

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        lines.append(layer_line("Ethernet", f"{eth.src} -> {eth.dst}   type=0x{eth.type:04x}"))

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        kind = {1: "request", 2: "reply"}.get(arp.op, f"op {arp.op}")
        lines.append(layer_line("ARP", f"{kind}   who has {arp.pdst}? tell {arp.psrc} ({arp.hwsrc})"))
        return lines

    if pkt.haslayer(IP):
        ip = pkt[IP]
        lines.append(
            layer_line("IP", f"{ip.src} -> {ip.dst}   proto={ip_protocol_name(ip.proto)} "
                             f"({ip.proto}) ttl={ip.ttl} len={ip.len}")
        )
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        lines.append(
            layer_line("IPv6", f"{ip6.src} -> {ip6.dst}   next header="
                               f"{ip_protocol_name(ip6.nh)} ({ip6.nh}) hlim={ip6.hlim}")
        )

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        lines.append(
            layer_line("TCP", f"{tcp.sport} -> {tcp.dport}   flags={format_tcp_flags(tcp.flags)} "
                              f"seq={tcp.seq} ack={tcp.ack} win={tcp.window}")
        )
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        lines.append(layer_line("UDP", f"{udp.sport} -> {udp.dport}   len={udp.len}"))

    if pkt.haslayer(ICMP):
        lines.extend(describe_icmp(pkt))
    elif pkt.haslayer(IPv6) and pkt[IPv6].nh == 58:
        icmp6 = pkt[IPv6].payload
        if hasattr(icmp6, "type") and hasattr(icmp6, "code"):
            lines.append(layer_line("ICMPv6", f"type={icmp6.type} code={icmp6.code}"))

    if pkt.haslayer(DNS):
        lines.extend(describe_dns(pkt))
    elif looks_like_http(pkt):
        lines.append(layer_line("HTTP", clean_payload(payload_bytes(pkt))))
    elif pkt.haslayer(Raw):
        data = payload_bytes(pkt)
        if is_mostly_printable(data):
            lines.append(layer_line("payload", clean_payload(data)))
        elif verbose:
            lines.append(layer_line("payload", f"{len(data)} bytes of binary data"))

    if verbose:
        data = payload_bytes(pkt)
        if data and not pkt.haslayer(DNS):
            lines.append(layer_line("hex", f"first {min(len(data), HEXDUMP_BYTES)} bytes"))
            lines.extend(hex_dump(data))

    return lines


def packet_label(pkt) -> str:
    """Name used for the per-protocol counters."""
    if pkt.haslayer(ARP):
        return "ARP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(IPv6):
        return "IPv6 other"
    if pkt.haslayer(IP):
        return "IP other"
    return "other"


def summary_line(pkt) -> str:
    """One line description of a packet, used by --quiet."""
    parts = []
    if pkt.haslayer(IP):
        parts.append(f"{pkt[IP].src} -> {pkt[IP].dst}")
    elif pkt.haslayer(IPv6):
        parts.append(f"{pkt[IPv6].src} -> {pkt[IPv6].dst}")

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        parts.append(f"TCP {tcp.sport}->{tcp.dport} [{format_tcp_flags(tcp.flags)}] "
                     f"{len(payload_bytes(pkt))}B")
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        parts.append(f"UDP {udp.sport}->{udp.dport} {len(payload_bytes(pkt))}B")
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        parts.append(f"ICMP {ICMP_TYPES.get(icmp.type, 'type ' + str(icmp.type))}")
    elif pkt.haslayer(ARP):
        arp = pkt[ARP]
        kind = {1: "request", 2: "reply"}.get(arp.op, f"op {arp.op}")
        parts.append(f"ARP {kind} {arp.psrc} -> {arp.pdst}")

    if not parts:
        parts.append(pkt.summary())
    return " | ".join(parts)


# --- the sniffer itself ------------------------------------------------------

class Sniffer:
    """Prints each packet and keeps the counters for the final summary."""

    def __init__(self, mode: str = "normal") -> None:
        self.mode = mode              # "quiet", "normal" or "verbose"
        self.total = 0
        self.byte_count = 0
        self.counts: Counter = Counter()

    def handle(self, pkt) -> None:
        """Print one packet and update the counters. This is sniff(prn=...)."""
        self.total += 1
        self.byte_count += len(pkt)
        self.counts[packet_label(pkt)] += 1

        stamp = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S")

        if self.mode == "quiet":
            print(f"{self.total:>5}  {stamp}  {summary_line(pkt)}", flush=True)
            return

        print(f"\n#{self.total}  {stamp}  len={len(pkt)}")
        for line in describe_packet(pkt, verbose=(self.mode == "verbose")):
            print(line)
        sys.stdout.flush()

    def print_summary(self, elapsed: float) -> None:
        """Print the capture summary: totals plus a count per protocol."""
        print(f"\n{RULE}")
        print("Capture summary")
        print(RULE)
        print(f"  packets captured : {self.total}")
        print(f"  bytes            : {self.byte_count}")
        print(f"  duration         : {elapsed:.1f} s")
        if self.counts:
            print("  per protocol     :")
            for name, count in self.counts.most_common():
                print(f"    {name:<10} {count}")
        else:
            print("  per protocol     : nothing captured")
        print(RULE)


# --- command line ------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser with every option the sniffer accepts."""
    parser = argparse.ArgumentParser(
        prog="sniffer.py",
        description="Capture packets and print a decoded summary of each one.",
        epilog="example: sudo python3 sniffer.py -i eth0 -c 20 -f 'tcp port 80'",
    )
    parser.add_argument(
        "-i", "--interface", default=None, metavar="IFACE",
        help="interface to capture on (default: Scapy's default interface)",
    )
    parser.add_argument(
        "-r", "--read", default=None, metavar="PCAP",
        help="read packets from a .pcap file instead of capturing live traffic",
    )
    parser.add_argument(
        "-c", "--count", type=int, default=0, metavar="N",
        help="stop after N packets (default: 0, capture until Ctrl-C)",
    )
    parser.add_argument(
        "-f", "--filter", default=None, metavar="BPF",
        help="BPF filter, for example 'tcp port 80' or 'udp port 53'",
    )
    parser.add_argument(
        "-o", "--save-pcap", default=None, metavar="PCAP",
        help="also save the captured packets to this .pcap file",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="print one line per packet instead of the full decode",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="print the full decode plus a hex dump of every payload",
    )
    parser.add_argument(
        "-L", "--list-interfaces", action="store_true",
        help="list the interfaces Scapy can see, then exit",
    )
    parser.add_argument(
        "--log", default=None, metavar="FILE",
        help="append one line per packet to this log file",
    )
    parser.add_argument(
        "--delay", type=float, default=0.0, metavar="SECONDS",
        help="pause this many seconds after each packet so the output can be read on screen",
    )
    return parser


def packet_line(pkt, number: int) -> str:
    """One readable line for a packet: number, time, addresses, protocol, size."""
    src_ip = dst_ip = "?"
    proto = pkt.lastlayer().name if pkt.lastlayer() is not None else "?"
    if pkt.haslayer(IP):
        src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(pkt[IP].proto, str(pkt[IP].proto))
    elif pkt.haslayer(ARP):
        src_ip, dst_ip = pkt[ARP].psrc, pkt[ARP].pdst
        proto = "ARP"
    return "[#{:<3}] {}  {} -> {}  {:<5} {} bytes".format(
        number, time.strftime("%H:%M:%S"), src_ip, dst_ip, proto, len(pkt))


def main(argv=None) -> int:
    """Parse the arguments, run the capture and print the summary."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.count < 0:
        parser.error("--count cannot be negative")
    if args.quiet and args.verbose:
        parser.error("-q/--quiet and -v/--verbose cannot be used together")
    if args.read and args.interface:
        parser.error("-i/--interface is only for live capture, not with -r/--read")

    if args.list_interfaces:
        for name in get_if_list():
            print(name)
        return 0

    mode = "quiet" if args.quiet else "verbose" if args.verbose else "normal"
    sniffer = Sniffer(mode=mode)
    saved_packets = []
    log_file = open(args.log, "a", encoding="utf-8") if args.log else None
    counter = {"n": 0}

    def handle(pkt) -> None:
        sniffer.handle(pkt)
        counter["n"] += 1
        line = packet_line(pkt, counter["n"])
        if args.delay or log_file:
            print(line)
        if log_file is not None:
            log_file.write(line + "\n")
            log_file.flush()
        if args.delay:
            time.sleep(args.delay)
        if args.save_pcap:
            saved_packets.append(pkt)

    print("sniffer.py - starting")
    print(f"  source       : {args.read or (args.interface or conf.iface)}"
          f"{' (pcap file)' if args.read else ' (live capture)'}")
    print(f"  filter       : {args.filter or 'none'}")
    print(f"  packet limit : {args.count or 'unlimited (Ctrl-C to stop)'}")
    print(f"  mode         : {mode}")
    print(RULE)

    started = time.monotonic()
    status = 0
    try:
        sniff(
            iface=args.interface,
            count=args.count,
            filter=args.filter,
            prn=handle,
            store=False,
            offline=args.read,
            # Scapy catches Ctrl-C inside sniff() and returns quietly unless we
            # ask it to pass the KeyboardInterrupt up to us.
            chainCC=True,
        )
    except KeyboardInterrupt:
        print("\n[stopped by Ctrl-C]")
    except PermissionError as exc:
        print(f"\nCannot open the capture device: {exc}", file=sys.stderr)
        print("Live capture needs root. Try:  sudo python3 sniffer.py -i <iface>", file=sys.stderr)
        status = 2
    except ImportError as exc:
        # Scapy raises this when no libpcap is installed and a filter was asked for.
        print(f"\nMissing system library: {exc}", file=sys.stderr)
        print("A BPF filter needs libpcap (Linux: apt install libpcap0.8 tcpdump, "
              "Windows: Npcap). Try again without -f, or install it.", file=sys.stderr)
        status = 2
    except Scapy_Exception as exc:
        print(f"\nScapy error: {exc}", file=sys.stderr)
        if args.filter:
            print("Check that the BPF filter is valid, for example 'tcp port 80'.", file=sys.stderr)
        status = 2
    except OSError as exc:
        print(f"\nI/O error: {exc}", file=sys.stderr)
        status = 2

    if log_file is not None:
        log_file.close()
        print(f"\nPacket log written to {args.log}")

    elapsed = time.monotonic() - started

    if args.save_pcap:
        if saved_packets:
            try:
                wrpcap(args.save_pcap, saved_packets)
                print(f"\nSaved {len(saved_packets)} packets to {args.save_pcap}")
            except OSError as exc:
                print(f"\nCould not write {args.save_pcap}: {exc}", file=sys.stderr)
                status = 2
        else:
            print("\nNothing captured, so no pcap file was written.", file=sys.stderr)

    sniffer.print_summary(elapsed)
    return status


if __name__ == "__main__":
    sys.exit(main())
