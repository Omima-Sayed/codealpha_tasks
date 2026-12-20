# CodeAlpha Cyber Security Internship — Tasks

Tasks completed during my **Cyber Security Internship at CodeAlpha** (Dec 2026 – Jan 2027).

## Tasks

| # | Task | Folder | What it is |
| --- | --- | --- | --- |
| 1 | Basic Network Sniffer | `Task1BasicNetwork_Sniffer` | A command line packet sniffer in Python with Scapy: live capture, layer-by-layer decoding, BPF filters, a packet log file and a capture summary. |
| 2 | Phishing Awareness Training | `Task2_Phishing_Awareness` | Awareness material on how to recognise and avoid phishing. |

## Task 1 — Basic Network Sniffer

A Python tool built with Scapy that captures packets from a network interface (or reads a saved .pcap file) and prints a readable decode of every packet: Ethernet addresses, IP addresses and TTL, TCP/UDP ports and flags, ICMP, ARP, plus a short preview of HTTP requests and DNS queries.

### Features

- Live capture on any interface, or offline reading of a .pcap file
- Layer-by-layer decoding of each packet
- BPF filters, for example `-f "tcp port 80"`
- Quiet mode (one line per packet) and verbose mode (with a hex dump)
- One-line summary per packet, and a full packet log written to a file (`--log`)
- Optional pacing (`--delay`) so the output can be followed on screen
- Save the capture to a new .pcap (`--save-pcap`)
- A summary at the end: packets, bytes, duration and per-protocol counts

### Install

    pip install -r requirements.txt

Live capture needs permission to open a raw socket: sudo on Linux and macOS, and Npcap installed on Windows.

### Usage

    python sniffer.py -L
    python sniffer.py --delay 1 --log packets.log
    python sniffer.py -c 10 -f "tcp port 80"
    python sniffer.py -r sample_capture.pcap

Press Ctrl-C to stop a live capture; the summary is still printed.

## Author

**Omima Sayed** — Computer and Systems Engineering student, Cyber Security Intern at CodeAlpha.
```
