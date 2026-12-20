# Basic Network Sniffer

A command line packet sniffer written in Python with Scapy.

It captures traffic on a network interface (or reads an existing `.pcap` file), decodes each
packet layer by layer, and prints a readable summary: Ethernet addresses, IP addresses,
TCP / UDP ports and flags, ICMP types, ARP, plus a short preview of HTTP requests and DNS
queries. When it stops, it prints a summary of how many packets of each protocol it saw.

Built as Task 1 (Basic Network Sniffer) of the CodeAlpha Cyber Security Internship.

## Files

| File | What it is |
| --- | --- |
| `sniffer.py` | The sniffer itself. |
| `requirements.txt` | Python dependency (Scapy). |
| `sample_output.txt` | Real output of the tool, produced from `sample_capture.pcap`. |
| `sample_capture.pcap` | A small capture used to test the decoder without root. |
| `EXPLAIN.md` | Walkthrough of the code in Egyptian Arabic, with interview questions. |
| `LINKEDIN.md` | Post text for LinkedIn. |
| `DEMO_SCRIPT.md` | 60 to 90 second script for the demo video. |

## Requirements

- Python 3.8 or newer
- Scapy 2.5 or newer (`pip install -r requirements.txt`)
- Permission to open a raw socket: `sudo` on Linux and macOS, and
  [Npcap](https://npcap.com/) installed on Windows
- For the `-f` (BPF filter) option: libpcap on Linux (`sudo apt install libpcap0.8 tcpdump`),
  or Npcap on Windows. Without libpcap, Scapy prints an error when a filter is used, and the
  tool tells you so instead of crashing with a traceback.

## Install

```bash
git clone https://github.com/<your-username>/codealpha-network-sniffer.git
cd codealpha-network-sniffer
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Show the options:

```bash
python3 sniffer.py --help
```

List the interfaces Scapy can see (useful on Windows, where interface names are long):

```bash
python3 sniffer.py -L
```

Capture 20 packets on `wlan0`, decoded view:

```bash
sudo python3 sniffer.py -i wlan0 -c 20
```

Capture only web traffic, until you press Ctrl-C:

```bash
sudo python3 sniffer.py -i wlan0 -f 'tcp port 80'
```

Watch DNS lookups only, one line per packet:

```bash
sudo python3 sniffer.py -i wlan0 -f 'udp port 53' -q
```

Look at the first 5 packets with a hex dump of every payload:

```bash
sudo python3 sniffer.py -i wlan0 -c 5 -v
```

Save what you capture so you can analyse it later:

```bash
sudo python3 sniffer.py -i wlan0 -c 100 -o capture.pcap
```

Analyse a saved capture, no root needed:

```bash
python3 sniffer.py -r sample_capture.pcap
```

| Option | Meaning |
| --- | --- |
| `-i, --interface` | Interface to capture on. Default is Scapy's default interface. |
| `-r, --read` | Read packets from a `.pcap` file instead of capturing live traffic. |
| `-c, --count` | Stop after N packets. `0` (the default) means capture until Ctrl-C. |
| `-f, --filter` | BPF filter, for example `'tcp port 80'` or `'udp port 53'`. |
| `-o, --save-pcap` | Also write the captured packets to a `.pcap` file. |
| `-q, --quiet` | One line per packet instead of the full decode. |
| `-v, --verbose` | Full decode plus a hex dump of every payload. |
| `-L, --list-interfaces` | List the interfaces Scapy can see, then exit. |

## Sample output

This is real output from `python3 sniffer.py -r sample_capture.pcap` (the full run is in
`sample_output.txt`):

```
sniffer.py - starting
  source       : sample_capture.pcap (pcap file)
  filter       : none
  packet limit : unlimited (Ctrl-C to stop)
  mode         : normal
--------------------------------------------------------------

#3  14:32:07  len=71
  Ethernet   3c:22:fb:1a:2b:3c -> e4:8d:8c:11:22:33   type=0x0800
  IP         192.168.1.23 -> 192.168.1.1   proto=UDP (17) ttl=64 len=57
  UDP        53412 -> 53   len=37
  DNS        example.com A  (query)

#4  14:32:07  len=98
  Ethernet   e4:8d:8c:11:22:33 -> 3c:22:fb:1a:2b:3c   type=0x0800
  IP         192.168.1.1 -> 192.168.1.23   proto=UDP (17) ttl=64 len=84
  UDP        53 -> 53412   len=64
  DNS        example.com A  (response)
  DNS        rcode=0 answers=1: example.com A 93.184.216.34

#8  14:32:07  len=189
  Ethernet   3c:22:fb:1a:2b:3c -> e4:8d:8c:11:22:33   type=0x0800
  IP         192.168.1.23 -> 93.184.216.34   proto=TCP (6) ttl=64 len=175
  TCP        51234 -> 80   flags=PSH,ACK seq=1001 ack=5001 win=64240
  HTTP       GET /index.html HTTP/1.1 Host: example.com User-Agent: Mozilla/5.0 (X11; Linux x86_64) Accept: text/html Connection: kee...

#11  14:32:07  len=74
  Ethernet   3c:22:fb:1a:2b:3c -> e4:8d:8c:11:22:33   type=0x0800
  IP         192.168.1.23 -> 8.8.8.8   proto=ICMP (1) ttl=64 len=60
  ICMP       echo request (type=8 code=0)
  payload    abcdefghijklmnopqrstuvwabcdefghi

--------------------------------------------------------------
Capture summary
--------------------------------------------------------------
  packets captured : 13
  bytes            : 1108
  duration         : 0.0 s
  per protocol     :
    TCP        6
    UDP        3
    ARP        2
    ICMP       2
--------------------------------------------------------------
```

## How it works

The tool has three parts: capture, decode, report.

**1. Capture.** `scapy.sniff()` opens a raw socket on the interface and hands every packet to
our `handle()` function. `store=False` means Scapy does not keep the packets in memory, so a
long capture does not fill RAM. Packets are only kept when you ask for `-o`. The BPF filter
(`-f`) is compiled by libpcap and applied by the kernel, so filtered packets never reach
Python at all.

**2. Decode.** For each packet, `describe_packet()` walks the layers with Scapy's
`haslayer()`:

- **Ethernet**: source and destination MAC, and the EtherType (`0x0800` IPv4, `0x0806` ARP,
  `0x86dd` IPv6).
- **ARP**: who is asking for which IP and what MAC answered. ARP has no IP layer, so it is
  handled and returned early.
- **IP**: source and destination address, protocol number, TTL, total length. Protocol
  numbers are translated to names with a small table (`6` is TCP, `17` is UDP, `1` is ICMP,
  and so on).
- **IPv6**: source, destination, next header and hop limit. Extension headers are not parsed.
- **TCP**: source and destination port, flags (`S` becomes `SYN`, `SA` becomes `SYN,ACK`),
  sequence and acknowledgement numbers, window size.
- **UDP**: ports and datagram length.
- **ICMP**: type and code translated to a name (`echo request`, `destination unreachable`).
- **DNS**: the question (name and record type) and, for a response, the return code and the
  first few answer records.
- **HTTP**: when a TCP packet is on port 80 / 8080 / 8000 / 8888, or its payload starts with
  a method such as `GET `, the payload is decoded as text and printed as one line.

**3. Report.** A `Sniffer` object keeps a counter per protocol plus the packet and byte
totals. `print_summary()` prints them when the capture ends, whether it ended because the
packet limit was reached or because you pressed Ctrl-C.

Two details worth knowing:

- Ctrl-C is handled with `chainCC=True` on `sniff()`. Without that flag Scapy catches the
  `KeyboardInterrupt` itself and returns quietly, and the tool could not print a clean
  "stopped by Ctrl-C" line. With it, `main()` catches the interrupt, prints the summary, and
  exits with status 0.
- Scapy 2.8 returns the DNS question and answer fields as lists, older versions return one
  record chained to the next. `dns_records()` flattens both, so the DNS output works on
  either version.

## Limitations

This is a teaching tool, not a replacement for Wireshark or tcpdump. It does not:

- decrypt TLS. Almost all traffic today is HTTPS, so you will see the TCP handshake and
  encrypted bytes, not the page content. HTTP preview only works on plain HTTP.
- reassemble TCP streams. Each packet is decoded on its own, so a long HTTP response shows
  as several partial payload previews, not one message.
- follow TCP sessions or label which packets belong to which connection.
- decode every protocol. Unknown protocols are counted as `IP other` / `IPv6 other` and
  printed with their IP header only.
- parse IPv6 extension headers, IP fragments, VLAN tags, or tunnelled packets in detail.
- capture on more than one interface at the same time.
- write rotating capture files for long runs, or produce pcapng files.
- run without root on Linux and macOS, because a raw socket needs `CAP_NET_RAW`.
- show packet loss on the interface. The summary counts what the tool received, which is not
  proof that nothing was dropped by the kernel.

Also note that the per-protocol summary counts the highest protocol it recognised, so a TCP
packet over IPv6 is counted under `TCP`, and an ICMPv6 packet under `IPv6 other`.

## Legal and ethical note

Packet capture reads traffic that is not addressed to you. Only run this on a network you own,
or on one where you have written permission to test. Capturing other people's traffic without
authorisation is illegal in most countries and is a disciplinary matter at a university or an
employer, even on a network you can log in to.

For the demo, the safe choices are your own home network, a hotspot from your own phone, or
the loopback interface (`-i lo`) which never leaves your machine. The included
`sample_capture.pcap` exists so the tool can be demonstrated with no live traffic at all.

## Tested with

- Python 3.10.12, Scapy 2.8.0, Linux
- `--help`, `-L`, argument validation, the full decode path (ARP, IPv4, IPv6, TCP, UDP, ICMP,
  ICMPv6, DNS query and response, HTTP request and response, binary payloads), `-q`, `-v`,
  `-c`, `-o` (written file re-read correctly), `-r`, the Ctrl-C path, and the error paths for
  a missing file, a missing libpcap, and no capture permission.
- Live capture on a real interface was not run in the test environment used to build this
  (no raw socket permission there). See `EXPLAIN.md` for what that means in practice.
