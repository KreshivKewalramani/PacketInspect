# PacketInspect: Network Packet Sniffer & Protocol Analyzer

A production-grade network packet sniffer demonstrating TCP/IP fundamentals, socket programming, protocol analysis, and robust debugging practices.

## Overview

PacketInspect captures and analyzes network packets at the link layer, parsing IPv4, TCP, UDP, and ICMP protocols. It demonstrates:

- **Networking Fundamentals**: TCP/IP stack understanding, protocol parsing, network debugging
- **System-Level Programming**: Raw socket creation, binary data manipulation, cross-platform compatibility
- **Software Engineering**: Comprehensive logging, error handling, statistics tracking, clean code architecture
- **Debugging & Robustness**: Production-grade logging, exception handling, graceful shutdown, resource cleanup

## Features

✅ **Multi-Protocol Support**: IPv4, TCP, UDP, ICMP parsing  
✅ **TCP Flag Analysis**: Detects SYN, ACK, FIN, RST, PSH flags  
✅ **Cross-Platform**: Windows (IPPROTO_IP + IOCTL) and Linux/macOS (AF_PACKET)  
✅ **Comprehensive Logging**: File and console output with timestamps  
✅ **Statistics Tracking**: Real-time packet count by protocol type  
✅ **Robust Error Handling**: Graceful exception handling and resource cleanup  
✅ **Privilege Validation**: Checks for required root/admin privileges  

## Installation

### Prerequisites

- **Python 3.8+**
- **Root/Administrator Privileges** (required for raw socket access)

### Setup

```bash
# Clone or download the project
git clone https://github.com/KreshivKewalramani/PacketInspect
cd PacketInspect

# No external dependencies required (uses Python stdlib)
```

## Usage

### Basic Usage

```bash
# Capture packets indefinitely (Linux/macOS - requires sudo)
sudo python3 packet_sniffer.py

# Windows (run Command Prompt as Administrator)
python packet_sniffer.py
```

### Capture Specific Number of Packets

```bash
# Capture 100 packets
sudo python3 packet_sniffer.py -c 100
```

### Specify Network Interface (advanced)

```bash
# Specify interface (platform-dependent)
sudo python3 packet_sniffer.py -i eth0 -c 50
```

### Stop Capture

Press `Ctrl+C` to stop the sniffer gracefully. Statistics will be printed before exit.

## Output Example

```
2026-07-08 14:23:45,123 - __main__ - INFO - PacketSniffer initialized on interface: None
2026-07-08 14:23:45,124 - __main__ - INFO - Raw socket created successfully
2026-07-08 14:23:45,125 - __main__ - INFO - Starting packet capture (limit: infinite packets)
2026-07-08 14:23:46,202 - __main__ - INFO - IPv4 Packet: 192.168.1.100 → 8.8.8.8 (TTL: 64, Protocol: 6)
2026-07-08 14:23:46,203 - __main__ - INFO -   TCP: 54321 → 443 [SYN] (Seq: 1234567890, Ack: 0)
2026-07-08 14:23:46,445 - __main__ - INFO - IPv4 Packet: 8.8.8.8 → 192.168.1.100 (TTL: 52, Protocol: 6)
2026-07-08 14:23:46,446 - __main__ - INFO -   TCP: 443 → 54321 [SYN,ACK] (Seq: 9876543210, Ack: 1234567891)
============================================================
PACKET CAPTURE STATISTICS
============================================================
Total Packets:    2
IPv4 Packets:     2
TCP Packets:      2
UDP Packets:      0
ICMP Packets:     0
Other Packets:    0
============================================================
```

## Architecture

### Core Components

1. **PacketSniffer** (Main class)
   - Socket creation with cross-platform support
   - Packet capture loop with error handling
   - Statistics tracking and reporting

2. **Protocol Parsers**
   - `IPv4Packet`: Extracts version, header length, TTL, protocol, source/dest IPs
   - `TCPSegment`: Parses ports, sequence numbers, flags (SYN/ACK/FIN/RST/PSH)
   - `UDPSegment`: Extracts ports and segment length
   - `ICMPPacket`: Parses type and code for diagnostics

3. **PacketStats**
   - Dataclass for aggregate packet statistics
   - Per-protocol packet counting

### Design Patterns

- **Separation of Concerns**: Protocol parsing isolated in dedicated classes
- **Robust Error Handling**: Try-catch blocks with logging at critical points
- **Resource Management**: Cleanup on exit, socket closure with exception handling
- **Logging Best Practices**: File + console output, structured log format, timestamps

## Technical Details

### Binary Parsing

Packets are parsed using Python's `struct` module for efficient binary unpacking:

```python
# TCP header parsing example
(src_port, dest_port, sequence, acknowledgment,
 offset_reserved_flags) = struct.unpack('>HHIIH', data[:14])
```

### Protocol Numbers

- **6**: TCP (Transmission Control Protocol)
- **17**: UDP (User Datagram Protocol)
- **1**: ICMP (Internet Control Message Protocol)

### TCP Flags

- **SYN (0x02)**: Synchronization/connection initiation
- **ACK (0x10)**: Acknowledgment
- **FIN (0x01)**: Connection termination
- **RST (0x04)**: Connection reset
- **PSH (0x08)**: Push (data immediately)

## Testing

### Manual Testing Scenarios

**Scenario 1: Capture HTTP Traffic**
```bash
# Terminal 1: Start sniffer
sudo python3 packet_sniffer.py -c 50

# Terminal 2: Generate traffic
curl http://example.com
```

**Scenario 2: Ping ICMP Packets**
```bash
# Terminal 1: Start sniffer
sudo python3 packet_sniffer.py -c 20

# Terminal 2: Generate ICMP
ping 8.8.8.8
```

**Scenario 3: DNS UDP Traffic**
```bash
# Terminal 1: Start sniffer
sudo python3 packet_sniffer.py -c 30

# Terminal 2: Generate DNS queries
nslookup google.com
```

## Known Limitations

- **IPv4 Only**: Currently parses IPv4 packets (IPv6 support can be added)
- **Payload Inspection**: Focuses on header parsing; payload extraction requires decryption for HTTPS
- **Platform-Specific**: Raw socket APIs differ between Windows, Linux, macOS
- **Performance**: Designed for learning/debugging, not production monitoring (see tcpdump/Wireshark for production)

## Future Enhancements

- [ ] IPv6 packet parsing
- [ ] Application-layer protocol detection (HTTP, DNS, SSH)
- [ ] Packet payload inspection (with TLS/encryption handling)
- [ ] Real-time filtering by IP/port/protocol
- [ ] Visualization dashboard
- [ ] Unit tests with mocked socket data
- [ ] Performance benchmarking

## Educational Value

This project demonstrates mastery of:

✅ **TCP/IP Fundamentals**: Packet structure, protocol layers, flag semantics  
✅ **Socket Programming**: Raw sockets, binary I/O, cross-platform abstractions  
✅ **System-Level Debugging**: Logging, error handling, resource cleanup  
✅ **Software Engineering**: Clean architecture, separation of concerns, type hints  
✅ **Network Debugging Tools**: Understanding what `tcpdump`, `Wireshark` do under the hood  

## License

Educational use. Modify and distribute freely.

## Author

Kreshiv Kewalramani  
B.Tech Computer Science & Financial Technology  
Manipal Institute of Technology (MIT Manipal)

---

**Note**: Requires root/administrator privileges for raw socket access. Use responsibly and only on networks you own or have permission to monitor.
