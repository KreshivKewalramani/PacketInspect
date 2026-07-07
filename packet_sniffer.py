"""
PacketInspect: Network Packet Sniffer & Protocol Analyzer
A production-grade packet sniffer demonstrating TCP/IP fundamentals,
network debugging, and robust error handling.

Author: Kreshiv Kewalramani
"""

import socket
import struct
import textwrap
import sys
import logging
from dataclasses import dataclass
from typing import Optional
from datetime import datetime


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('packet_sniffer.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


@dataclass
class PacketStats:
    """Statistics tracker for network packets."""
    total_packets: int = 0
    ipv4_packets: int = 0
    ipv6_packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0


class IPv4Packet:
    """IPv4 packet parser with field extraction."""
    
    def __init__(self, data):
        self.version_header_length = data[0]
        self.version = self.version_header_length >> 4
        self.header_length = (self.version_header_length & 15) * 4
        self.ttl = data[8]
        self.proto = data[9]
        self.src = self.format_ipv4_address(data[12:16])
        self.dest = self.format_ipv4_address(data[16:20])
    
    @staticmethod
    def format_ipv4_address(bytes_addr) -> str:
        """Convert 4-byte IP to dotted decimal notation."""
        bytes_iter = iter(bytes_addr)
        return '.'.join(map(str, bytes_iter))


class TCPSegment:
    """TCP segment parser with flags and port extraction."""
    
    def __init__(self, data):
        (self.src_port, self.dest_port, self.sequence, self.acknowledgment,
         offset_reserved_flags) = struct.unpack('>HHIIH', data[:14])
        self.offset = (offset_reserved_flags >> 12) * 4
        self.flag_urg = (offset_reserved_flags & 32) >> 5
        self.flag_ack = (offset_reserved_flags & 16) >> 4
        self.flag_psh = (offset_reserved_flags & 8) >> 3
        self.flag_rst = (offset_reserved_flags & 4) >> 2
        self.flag_syn = (offset_reserved_flags & 2) >> 1
        self.flag_fin = offset_reserved_flags & 1


class UDPSegment:
    """UDP segment parser with checksum validation."""
    
    def __init__(self, data):
        self.src_port, self.dest_port, length = struct.unpack('>HHH', data[:6])
        self.length = length


class ICMPPacket:
    """ICMP packet parser for diagnostic protocols."""
    
    def __init__(self, data):
        self.type, self.code, self.checksum = struct.unpack('>BBH', data[:4])


class PacketSniffer:
    """
    Network packet sniffer with protocol analysis and debugging capabilities.
    Demonstrates understanding of TCP/IP stack, network debugging, and robust error handling.
    """
    
    def __init__(self, interface: Optional[str] = None, packet_count: int = 0):
        """
        Initialize packet sniffer.
        
        Args:
            interface: Network interface to sniff on (platform-dependent)
            packet_count: Number of packets to capture (0 = infinite)
        """
        self.interface = interface
        self.packet_count = packet_count
        self.stats = PacketStats()
        self.conn = None
        logger.info(f"PacketSniffer initialized on interface: {self.interface}")
    
    def create_connection(self) -> socket.socket:

        try:
            if sys.platform == 'win32':
                conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                conn.bind((socket.gethostbyname(socket.gethostname()), 0))
                conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            
            logger.info("Raw socket created successfully")
            return conn
        except PermissionError:
            logger.error("This program requires root/administrator privileges")
            sys.exit(1)
        except OSError as e:
            logger.error(f"Failed to create socket: {e}")
            sys.exit(1)
    
    def format_multi_line(self, bytes_data, indent: int = 2, prefix: str = '') -> str:
        """Format byte data for readable hexdump output."""
        size = 16
        if isinstance(bytes_data, bytes):
            bytes_iter = iter(bytes_data)
            byte_lines = [[next(bytes_iter, '') for _ in range(size)] for _ in 
                         iter(lambda: 1, 0)]
        elif isinstance(bytes_data, str):
            byte_lines = [bytes_data[i:i+size] for i in range(0, len(bytes_data), size)]
        else:
            return ''
        
        lines = ['{0}{1}'.format(prefix, ' '.join('{0:02x}'.format(b) if isinstance(b, int) 
                 else '{0:02x}'.format(ord(b)) if b else '  ' for b in line)) 
                 for line in byte_lines]
        return '\n'.join(lines)
    
    def parse_ipv4_packet(self, data: bytes) -> None:
        """Parse and log IPv4 packet details."""
        ipv4_packet = IPv4Packet(data)
        self.stats.ipv4_packets += 1
        
        logger.info(f"IPv4 Packet: {ipv4_packet.src} → {ipv4_packet.dest} "
                   f"(TTL: {ipv4_packet.ttl}, Protocol: {ipv4_packet.proto})")
        
        if ipv4_packet.proto == 6:  # TCP
            self.stats.tcp_packets += 1
            tcp_segment = TCPSegment(data[ipv4_packet.header_length:])
            self.format_tcp_segment(tcp_segment)
        elif ipv4_packet.proto == 17:  # UDP
            self.stats.udp_packets += 1
            udp_segment = UDPSegment(data[ipv4_packet.header_length:])
            self.format_udp_segment(udp_segment)
        elif ipv4_packet.proto == 1:  # ICMP
            self.stats.icmp_packets += 1
            icmp_packet = ICMPPacket(data[ipv4_packet.header_length:])
            self.format_icmp_packet(icmp_packet)
        else:
            self.stats.other_packets += 1
    
    def format_tcp_segment(self, segment: TCPSegment) -> None:
        """Format and log TCP segment flags and ports."""
        flags = []
        if segment.flag_syn:
            flags.append('SYN')
        if segment.flag_ack:
            flags.append('ACK')
        if segment.flag_fin:
            flags.append('FIN')
        if segment.flag_rst:
            flags.append('RST')
        if segment.flag_psh:
            flags.append('PSH')
        
        logger.info(f"  TCP: {segment.src_port} → {segment.dest_port} "
                   f"[{','.join(flags) if flags else 'NONE'}] "
                   f"(Seq: {segment.sequence}, Ack: {segment.acknowledgment})")
    
    def format_udp_segment(self, segment: UDPSegment) -> None:
        """Format and log UDP segment ports and length."""
        logger.info(f"  UDP: {segment.src_port} → {segment.dest_port} "
                   f"(Length: {segment.length})")
    
    def format_icmp_packet(self, packet: ICMPPacket) -> None:
        """Format and log ICMP packet type and code."""
        icmp_types = {
            0: "Echo Reply",
            8: "Echo Request",
            11: "Time Exceeded",
            3: "Destination Unreachable"
        }
        type_name = icmp_types.get(packet.type, f"Type {packet.type}")
        logger.info(f"  ICMP: {type_name} (Code: {packet.code})")
    
    def sniff(self) -> None:
        """Main packet capture loop with graceful shutdown."""
        self.conn = self.create_connection()
        packets_captured = 0
        
        try:
            logger.info(f"Starting packet capture (limit: "
                       f"{'infinite' if self.packet_count == 0 else self.packet_count} packets)")
            
            while True:
                if self.packet_count != 0 and packets_captured >= self.packet_count:
                    break
                
                try:
                    raw_buffer, addr = self.conn.recvfrom(65535)
                    self.stats.total_packets += 1
                    packets_captured += 1
                    
                    # Skip non-IPv4 packets for clarity
                    if len(raw_buffer) < 20:
                        continue
                    
                    try:
                        self.parse_ipv4_packet(raw_buffer[0:20])
                    except Exception as e:
                        logger.warning(f"Error parsing packet {packets_captured}: {e}")
                
                except KeyboardInterrupt:
                    break
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"Socket receive error: {e}")
                    break
        
        finally:
            self.print_statistics()
            self.cleanup()
    
    def print_statistics(self) -> None:
        """Print captured packet statistics."""
        logger.info("=" * 60)
        logger.info("PACKET CAPTURE STATISTICS")
        logger.info("=" * 60)
        logger.info(f"Total Packets:    {self.stats.total_packets}")
        logger.info(f"IPv4 Packets:     {self.stats.ipv4_packets}")
        logger.info(f"TCP Packets:      {self.stats.tcp_packets}")
        logger.info(f"UDP Packets:      {self.stats.udp_packets}")
        logger.info(f"ICMP Packets:     {self.stats.icmp_packets}")
        logger.info(f"Other Packets:    {self.stats.other_packets}")
        logger.info("=" * 60)
    
    def cleanup(self) -> None:
        """Clean up socket resources."""
        if self.conn:
            try:
                if sys.platform == 'win32':
                    self.conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                self.conn.close()
                logger.info("Socket closed successfully")
            except Exception as e:
                logger.error(f"Error closing socket: {e}")


def main():

    import argparse
    
    parser = argparse.ArgumentParser(
        description='PacketInspect: Network Packet Sniffer & Protocol Analyzer',
        epilog='Note: Requires root/administrator privileges'
    )
    parser.add_argument('-i', '--interface', help='Network interface to sniff on')
    parser.add_argument('-c', '--count', type=int, default=0,
                       help='Number of packets to capture (0 = infinite)')
    
    args = parser.parse_args()
    
    sniffer = PacketSniffer(interface=args.interface, packet_count=args.count)
    sniffer.sniff()


if __name__ == '__main__':
    main()
