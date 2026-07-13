# DDoS Tool — Red-Team Characterization

**Multi-vector DDoS simulation tool for infrastructure stress-testing and defensive training.**

## What It Does

- Sends SYN, UDP, and ICMP floods to a target IP and port.
- Spoofs source IPs, randomizes TTL and TCP window sizes.
- Fragments UDP packets to bypass simple filters.
- Injects jitter to avoid pattern detection.
- Outputs a JSON report with total packets, bytes, and packets-per-second.

## Requirements

- Python 3.9+
- Linux with libpcap installed
- Root/sudo access for raw packet sending

## Installation

```bash
git clone https://github.com/your-username/ddos-tool.git
cd ddos-tool
pip install -r requirements.txt
