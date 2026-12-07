# CodeAlpha_NetworkSniffer

Basic network sniffer in Python using **scapy**. Built for the CodeAlpha
Cyber Security Internship (Task 1).

## Features
- Captures live packets on a chosen interface
- Shows time, protocol (TCP / UDP / ICMP / ARP), source and destination IP
- Shows ports, TCP flags and packet length
- Payload preview (printable characters only)
- BPF filters (e.g. `tcp port 80`), packet count limit
- Protocol summary at the end
- Saves capture to `.pcap` (open in Wireshark)
- **GUI dashboard** (`gui_dashboard.py`): live packet table, protocol chart,
  top source IPs, packet detail view, start/stop/clear/save buttons

## Requirements
- Python 3.8+
- Root / administrator rights (packet capture needs it)
- Linux (Kali recommended). On Windows install Npcap.

## Installation
```bash
git clone https://github.com/meet07-07/CodeAlpha_NetworkSniffer.git
cd CodeAlpha_NetworkSniffer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
sudo venv/bin/python sniffer.py                     # until Ctrl+C
sudo venv/bin/python sniffer.py -c 50               # 50 packets
sudo venv/bin/python sniffer.py -i eth0             # specific interface
sudo venv/bin/python sniffer.py -f "tcp port 80"    # filter
sudo venv/bin/python sniffer.py -o capture.pcap     # save pcap
```

| Option | Meaning |
|--------|---------|
| `-i`, `--iface` | Interface (eth0, wlan0...) |
| `-c`, `--count` | Number of packets (0 = unlimited) |
| `-f`, `--filter` | BPF filter |
| `-o`, `--output` | Save to pcap file |

## GUI Dashboard
Needs Tkinter (`sudo apt install python3-tk` on Kali/Debian).
```bash
sudo venv/bin/python gui_dashboard.py
```
If the window does not open under sudo ("no display"), run `xhost +local:root`
first, or use `sudo -E venv/bin/python gui_dashboard.py`.

1. Choose the interface (eth0, wlan0...) and optional BPF filter
2. Click **Start**, then run `python3 generate_traffic.py` in another terminal
3. Click any row to see full packet layers and payload
4. **Stop**, then **Save .pcap** to open in Wireshark

## Testing
Terminal 1:
```bash
sudo venv/bin/python sniffer.py -o capture.pcap
```
Terminal 2:
```bash
python3 generate_traffic.py
```

## Sample output
```
[10:42:01] UDP   192.168.1.5 -> 8.8.8.8 | 51234 -> 53 | len=72
        payload: .........example.com.....
[10:42:01] TCP   192.168.1.5 -> 93.184.216.34 | 40122 -> 80 flags=PA | len=140
        payload: GET / HTTP/1.1..Host: example.com..
```
## Screenshots

### GUI dashboard - ICMP packet inspector
![ICMP packet](Screenshot%202026-12-07%20162959.png)

### GUI dashboard - DNS packet inspector
![DNS packet](Screenshot%202026-12-07%20163033.png)

## How it works
1. `sniff()` from scapy captures packets from the network interface.
2. Each packet goes to `process_packet()`.
3. Layers (IP, TCP, UDP, ICMP, ARP, Raw) are checked and the useful fields printed.
4. Counters keep protocol statistics for the final summary.

## Disclaimer
For educational use only. Use it on networks you own or have written
permission to monitor.

## Author
Prajapati Meet - CodeAlpha Cyber Security Intern

## Windows
1. Install Python from python.org (tick "Add Python to PATH"; Tkinter is included)
2. Install **Npcap** from https://npcap.com (tick "WinPcap API-compatible Mode")
3. Open **CMD as Administrator**, go to the project folder:
```
pip install -r requirements.txt
python gui_dashboard.py
```
CLI version: `python sniffer.py -c 20` (list interfaces with
`python -c "from scapy.all import conf; print(conf.ifaces)"`).
