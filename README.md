# NetScope 🔬

A lightweight CLI network packet sniffer built with Python and Scapy. Capture and inspect live traffic on any interface with real-time output and optional pcap export.

## Features

- Live packet capture with colored terminal output
- Protocol detection: TCP, UDP, ICMP, DNS, HTTP
- Filter by protocol or custom BPF expression
- Save captures to `.pcap` files (open in Wireshark)
- Summary stats on exit — protocol distribution & top source IPs
- Auto or manual interface selection

## Requirements

- Python 3.10+
- Root / sudo (required for raw socket access)

## Installation

```bash
git clone https://github.com/your-username/netscope.git
cd netscope
pip install -r requirements.txt
```

## Usage

```bash
sudo python3 cli.py [OPTIONS]
```

### Options

| Flag | Description |
|------|-------------|
| `-i, --iface TEXT` | Network interface to listen on (default: auto) |
| `-f, --filter TEXT` | Protocol filter: `TCP` `UDP` `ICMP` `DNS` `HTTP` |
| `-b, --bpf TEXT` | Raw BPF filter string (e.g. `"port 443"`) |
| `-o, --output FILE` | Save capture to a `.pcap` file |
| `-n, --count INTEGER` | Stop after N packets (default: unlimited) |

### Examples

```bash
# Capture all traffic on auto-selected interface
sudo python3 cli.py

# Capture only DNS traffic on Wi-Fi
sudo python3 cli.py -i en0 -f DNS

# Capture HTTP traffic and save to file
sudo python3 cli.py -f HTTP -o capture.pcap

# Use a BPF filter for a specific port
sudo python3 cli.py -b "port 443"

# Capture 100 packets then stop
sudo python3 cli.py -n 100
```

### Sample Output

```
  NetScope 🔬  |  Press Ctrl+C to stop
  Interface : en0
  Filter    : DNS

────────────────────────────────────────────────────────────────────────────────
TIME      PROTO   SOURCE                 DESTINATION            LEN   PAYLOAD
────────────────────────────────────────────────────────────────────────────────
14:32:01  DNS     192.168.1.5:53291      8.8.8.8:53              72   DNS google.com.
14:32:01  DNS     8.8.8.8:53             192.168.1.5:53291       88   DNS response
14:32:03  DNS     192.168.1.5:51820      1.1.1.1:53              68   DNS github.com.
```

Press `Ctrl+C` to stop and print a summary:

```
────────────────────────────────────────────────────────────────────────────────
  SUMMARY — 142 packets captured
────────────────────────────────────────────────────────────────────────────────

  Protocol distribution:
  TCP      ████████████████████████████ 98
  DNS      ████████ 28
  UDP      ████ 16

  Top source IPs:
  192.168.1.5          87 packets
  8.8.8.8              34 packets
  1.1.1.1              21 packets
```

## Project Structure

```
netscope/
├── cli.py          # CLI entry point
├── sniffer.py      # Packet capture engine
└── requirements.txt
```

## License

MIT
