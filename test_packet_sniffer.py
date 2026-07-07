"""
Unit tests for PacketInspect packet sniffer.
Demonstrates comprehensive testing practices with mocked socket data.

Run with: python -m pytest test_packet_sniffer.py -v
"""

import unittest
from unittest.mock import Mock, patch, MagicMock
import struct
from packet_sniffer import (
    IPv4Packet, TCPSegment, UDPSegment, ICMPPacket,
    PacketSniffer, PacketStats
)


class TestIPv4Packet(unittest.TestCase):
    """Test IPv4 packet parsing."""
    
    def setUp(self):
        """Create sample IPv4 packet data."""
        # IPv4 header: version=4, header_len=5, TTL=64, proto=6 (TCP)
        # Source: 192.168.1.100, Dest: 8.8.8.8
        self.ipv4_data = bytes([
            0x45,  # Version (4) + Header Length (5)
            0x00,  # DSCP + ECN
            0x00, 0x34,  # Total Length
            0x00, 0x00,  # Identification
            0x00, 0x00,  # Flags + Fragment Offset
            0x40,  # TTL = 64
            0x06,  # Protocol = 6 (TCP)
            0x00, 0x00,  # Checksum
            192, 168, 1, 100,  # Source IP
            8, 8, 8, 8  # Dest IP
        ])
    
    def test_ipv4_version(self):
        """Test IPv4 version extraction."""
        packet = IPv4Packet(self.ipv4_data)
        self.assertEqual(packet.version, 4)
    
    def test_ipv4_header_length(self):
        """Test IPv4 header length calculation."""
        packet = IPv4Packet(self.ipv4_data)
        self.assertEqual(packet.header_length, 20)  # 5 * 4 = 20 bytes
    
    def test_ipv4_ttl(self):
        """Test IPv4 TTL extraction."""
        packet = IPv4Packet(self.ipv4_data)
        self.assertEqual(packet.ttl, 64)
    
    def test_ipv4_protocol(self):
        """Test IPv4 protocol field."""
        packet = IPv4Packet(self.ipv4_data)
        self.assertEqual(packet.proto, 6)  # TCP
    
    def test_ipv4_source_address(self):
        """Test IPv4 source address parsing."""
        packet = IPv4Packet(self.ipv4_data)
        self.assertEqual(packet.src, '192.168.1.100')
    
    def test_ipv4_dest_address(self):
        """Test IPv4 destination address parsing."""
        packet = IPv4Packet(self.ipv4_data)
        self.assertEqual(packet.dest, '8.8.8.8')
    
    def test_ipv4_format_address(self):
        """Test IPv4 address formatter utility."""
        address = IPv4Packet.format_ipv4_address(bytes([192, 168, 0, 1]))
        self.assertEqual(address, '192.168.0.1')


class TestTCPSegment(unittest.TestCase):
    """Test TCP segment parsing."""
    
    def setUp(self):
        """Create sample TCP segment data."""
        # TCP header with ports, sequence, acknowledgment, and SYN flag
        # Source port: 54321, Dest port: 443
        # Sequence: 1000, Acknowledgment: 0, SYN flag set
        self.tcp_data = struct.pack('>HHIIH',
            54321,  # Source port
            443,    # Dest port
            1000,   # Sequence number
            0,      # Acknowledgment
            (5 << 12) | 0x0002  # Offset (5) + Flags (SYN=0x0002)
        ) + b'\x00' * 12  # Padding
    
    def test_tcp_source_port(self):
        """Test TCP source port extraction."""
        segment = TCPSegment(self.tcp_data)
        self.assertEqual(segment.src_port, 54321)
    
    def test_tcp_dest_port(self):
        """Test TCP destination port extraction."""
        segment = TCPSegment(self.tcp_data)
        self.assertEqual(segment.dest_port, 443)
    
    def test_tcp_sequence(self):
        """Test TCP sequence number extraction."""
        segment = TCPSegment(self.tcp_data)
        self.assertEqual(segment.sequence, 1000)
    
    def test_tcp_acknowledgment(self):
        """Test TCP acknowledgment extraction."""
        segment = TCPSegment(self.tcp_data)
        self.assertEqual(segment.acknowledgment, 0)
    
    def test_tcp_syn_flag(self):
        """Test TCP SYN flag detection."""
        segment = TCPSegment(self.tcp_data)
        self.assertTrue(segment.flag_syn)
        self.assertFalse(segment.flag_ack)
        self.assertFalse(segment.flag_fin)
    
    def test_tcp_ack_flag(self):
        """Test TCP ACK flag detection."""
        tcp_data_ack = struct.pack('>HHIIH',
            54321, 443, 1000, 2000,
            (5 << 12) | 0x0010  # ACK flag
        ) + b'\x00' * 12
        segment = TCPSegment(tcp_data_ack)
        self.assertTrue(segment.flag_ack)
        self.assertFalse(segment.flag_syn)
    
    def test_tcp_multiple_flags(self):
        """Test TCP multiple flags (SYN+ACK)."""
        tcp_data_syn_ack = struct.pack('>HHIIH',
            54321, 443, 1000, 2000,
            (5 << 12) | 0x0012  # SYN + ACK flags
        ) + b'\x00' * 12
        segment = TCPSegment(tcp_data_syn_ack)
        self.assertTrue(segment.flag_syn)
        self.assertTrue(segment.flag_ack)


class TestUDPSegment(unittest.TestCase):
    """Test UDP segment parsing."""
    
    def setUp(self):
        """Create sample UDP segment data."""
        # UDP header: source port 53, dest port 12345, length 28
        self.udp_data = struct.pack('>HHH', 53, 12345, 28) + b'\x00' * 4
    
    def test_udp_source_port(self):
        """Test UDP source port extraction."""
        segment = UDPSegment(self.udp_data)
        self.assertEqual(segment.src_port, 53)
    
    def test_udp_dest_port(self):
        """Test UDP destination port extraction."""
        segment = UDPSegment(self.udp_data)
        self.assertEqual(segment.dest_port, 12345)
    
    def test_udp_length(self):
        """Test UDP segment length extraction."""
        segment = UDPSegment(self.udp_data)
        self.assertEqual(segment.length, 28)


class TestICMPPacket(unittest.TestCase):
    """Test ICMP packet parsing."""
    
    def setUp(self):
        """Create sample ICMP packet data."""
        # ICMP Echo Request: type=8, code=0, checksum=0x1234
        self.icmp_data = struct.pack('>BBH', 8, 0, 0x1234) + b'\x00' * 4
    
    def test_icmp_echo_request_type(self):
        """Test ICMP echo request type."""
        packet = ICMPPacket(self.icmp_data)
        self.assertEqual(packet.type, 8)
    
    def test_icmp_code(self):
        """Test ICMP code extraction."""
        packet = ICMPPacket(self.icmp_data)
        self.assertEqual(packet.code, 0)
    
    def test_icmp_checksum(self):
        """Test ICMP checksum extraction."""
        packet = ICMPPacket(self.icmp_data)
        self.assertEqual(packet.checksum, 0x1234)


class TestPacketStats(unittest.TestCase):
    """Test packet statistics tracking."""
    
    def test_stats_initialization(self):
        """Test statistics initialization."""
        stats = PacketStats()
        self.assertEqual(stats.total_packets, 0)
        self.assertEqual(stats.ipv4_packets, 0)
        self.assertEqual(stats.tcp_packets, 0)
        self.assertEqual(stats.udp_packets, 0)
        self.assertEqual(stats.icmp_packets, 0)
        self.assertEqual(stats.other_packets, 0)
    
    def test_stats_increment(self):
        """Test statistics increment."""
        stats = PacketStats()
        stats.total_packets += 1
        stats.ipv4_packets += 1
        stats.tcp_packets += 1
        
        self.assertEqual(stats.total_packets, 1)
        self.assertEqual(stats.ipv4_packets, 1)
        self.assertEqual(stats.tcp_packets, 1)


class TestPacketSniffer(unittest.TestCase):
    """Test PacketSniffer core functionality."""
    
    def setUp(self):
        """Initialize sniffer for testing."""
        self.sniffer = PacketSniffer(packet_count=10)
    
    def test_sniffer_initialization(self):
        """Test sniffer initialization."""
        self.assertEqual(self.sniffer.packet_count, 10)
        self.assertIsNotNone(self.sniffer.stats)
        self.assertEqual(self.sniffer.stats.total_packets, 0)
    
    def test_format_multi_line_bytes(self):
        """Test byte formatting for hexdump."""
        data = bytes([0x48, 0x65, 0x6c, 0x6c, 0x6f])  # "Hello"
        result = self.sniffer.format_multi_line(data)
        self.assertIn('48', result)
        self.assertIn('65', result)
    
    @patch('socket.socket')
    def test_socket_creation_linux(self, mock_socket):
        """Test raw socket creation on Linux."""
        mock_sock_instance = MagicMock()
        mock_socket.return_value = mock_sock_instance
        
        with patch('sys.platform', 'linux'):
            conn = self.sniffer.create_connection()
            # Verify socket was created with AF_PACKET
            mock_socket.assert_called_once_with(
                3,  # AF_PACKET
                1,  # SOCK_RAW
                3   # ntohs(3)
            )
    
    @patch('socket.socket')
    def test_socket_creation_permission_error(self, mock_socket):
        """Test socket creation with permission error."""
        mock_socket.side_effect = PermissionError("Operation not permitted")
        
        with self.assertRaises(SystemExit):
            self.sniffer.create_connection()
    
    def test_format_tcp_segment_with_flags(self):
        """Test TCP segment formatting."""
        tcp_data = struct.pack('>HHIIH',
            54321, 443, 1000, 2000,
            (5 << 12) | 0x0012  # SYN + ACK
        ) + b'\x00' * 12
        segment = TCPSegment(tcp_data)
        
        # Verify flags are set
        self.assertTrue(segment.flag_syn)
        self.assertTrue(segment.flag_ack)


class TestIntegration(unittest.TestCase):
    """Integration tests for packet parsing pipeline."""
    
    def test_full_packet_pipeline(self):
        """Test complete IPv4->TCP parsing pipeline."""
        # Construct a minimal IPv4+TCP packet
        ipv4_header = bytes([
            0x45, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x00,
            0x40, 0x06, 0x00, 0x00,
            192, 168, 1, 100,  # Source: 192.168.1.100
            8, 8, 8, 8  # Dest: 8.8.8.8
        ])
        
        tcp_header = struct.pack('>HHIIH',
            54321, 443, 1000, 0,
            (5 << 12) | 0x0002
        ) + b'\x00' * 12
        
        full_packet = ipv4_header + tcp_header
        
        # Parse IPv4
        ipv4 = IPv4Packet(ipv4_header)
        self.assertEqual(ipv4.proto, 6)  # TCP protocol
        
        # Parse TCP from remaining data
        tcp = TCPSegment(tcp_header)
        self.assertEqual(tcp.src_port, 54321)
        self.assertEqual(tcp.dest_port, 443)
        self.assertTrue(tcp.flag_syn)


if __name__ == '__main__':
    unittest.main()
