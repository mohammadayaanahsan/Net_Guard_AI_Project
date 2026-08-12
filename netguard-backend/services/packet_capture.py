"""
NetGuard AI - Packet Capture Service
Simulates and manages network packet capture for the dashboard.
In production, this integrates with Scapy for real packet capture.
"""
import random
import time
import threading
import psutil
from datetime import datetime
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, asdict
import logging

logger = logging.getLogger(__name__)


@dataclass
class PacketData:
    """Represents a captured network packet with extracted features."""
    timestamp: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_size: int
    tcp_flags: str
    flow_duration: float
    inter_arrival_time: float
    
    # Features for ML model
    features: Dict
    
    def to_dict(self):
        return {
            'timestamp': self.timestamp,
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'source_port': self.source_port,
            'destination_port': self.destination_port,
            'protocol': self.protocol,
            'packet_size': self.packet_size,
            'tcp_flags': self.tcp_flags,
            'flow_duration': self.flow_duration,
            'inter_arrival_time': self.inter_arrival_time,
            'features': self.features
        }


class PacketCaptureService:
    """
    Service for capturing and processing network packets.
    
    In demo mode, generates realistic simulated network traffic.
    In production mode, uses Scapy to capture real packets.
    """
    
    # Common ports for realistic simulation
    COMMON_PORTS = {
        80: 'HTTP',
        443: 'HTTPS',
        22: 'SSH',
        21: 'FTP',
        53: 'DNS',
        25: 'SMTP',
        110: 'POP3',
        143: 'IMAP',
        3306: 'MySQL',
        5432: 'PostgreSQL',
        3389: 'RDP',
        8080: 'HTTP-Alt',
        27017: 'MongoDB',
        6379: 'Redis'
    }
    
    # Known malicious IP patterns for simulation
    MALICIOUS_IP_RANGES = [
        ('185.', 'Russia'),
        ('194.', 'China'),
        ('103.', 'India'),
        ('91.', 'Brazil'),
        ('61.', 'North Korea'),
        ('5.', 'Iran'),
        ('31.', 'Romania'),
        ('185.220.', 'Anonymous Proxy')
    ]
    
    PROTOCOLS = ['TCP', 'UDP', 'ICMP']
    TCP_FLAGS = ['SYN', 'ACK', 'PSH', 'FIN', 'RST', 'SYN-ACK']
    
    def __init__(self, mode: str = 'simulation'):
        """
        Initialize packet capture service.
        
        Args:
            mode: 'simulation' for demo data, 'live' for real capture
        """
        self.mode = mode
        self.is_capturing = False
        self.capture_thread = None
        self.callbacks: List[Callable] = []
        self.statistics = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'other_packets': 0,
            'start_time': None
        }
        logger.info(f"PacketCaptureService initialized in {mode} mode")
    
    def register_callback(self, callback: Callable):
        """Register a callback function to be called on each packet."""
        self.callbacks.append(callback)
        logger.debug(f"Callback registered. Total: {len(self.callbacks)}")
    
    def generate_ip(self, is_malicious: bool = False) -> str:
        """Generate a realistic IP address."""
        if is_malicious and random.random() < 0.7:
            prefix, country = random.choice(self.MALICIOUS_IP_RANGES)
            if '.' in prefix[:-1]:
                return f"{prefix}{random.randint(1, 255)}.{random.randint(1, 255)}"
            return f"{prefix}{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
        
        # Generate internal network IPs (192.168.x.x)
        if random.random() < 0.4:
            return f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
        
        # Generate random public IPs
        return f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
    
    def generate_packet(self, is_threat: bool = False) -> PacketData:
        """Generate a simulated network packet."""
        protocol = random.choices(
            self.PROTOCOLS, 
            weights=[70, 25, 5]
        )[0]
        
        # Determine ports
        if random.random() < 0.6:
            dst_port = random.choice(list(self.COMMON_PORTS.keys()))
        else:
            dst_port = random.randint(1024, 65535)
        
        src_port = random.randint(1024, 65535)
        
        # Generate IPs
        src_ip = self.generate_ip(is_malicious=is_threat)
        dst_ip = self.generate_ip(is_malicious=False)
        
        # Packet characteristics
        if is_threat:
            # Threat packets are often larger or have suspicious patterns
            packet_size = random.randint(500, 1500) if random.random() < 0.5 else random.randint(64, 200)
            flow_duration = random.uniform(0.01, 0.5)
        else:
            packet_size = random.randint(64, 1400)
            flow_duration = random.uniform(0.1, 10.0)
        
        # Extract features for ML
        features = self.extract_features(
            src_ip, dst_ip, src_port, dst_port, protocol,
            packet_size, flow_duration
        )
        
        return PacketData(
            timestamp=datetime.utcnow().isoformat(),
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol=protocol,
            packet_size=packet_size,
            tcp_flags=random.choice(self.TCP_FLAGS) if protocol == 'TCP' else '',
            flow_duration=flow_duration,
            inter_arrival_time=random.uniform(0.001, 1.0),
            features=features
        )
    
    def extract_features(self, src_ip: str, dst_ip: str, src_port: int, 
                         dst_port: int, protocol: str, packet_size: int,
                         flow_duration: float) -> Dict:
        """
        Extract 15+ features from packet for ML classification.
        These features match what the CICIDS2017 dataset provides.
        """
        features = {
            # Flow features
            'flow_duration': flow_duration,
            'total_fwd_packets': random.randint(1, 50),
            'total_bwd_packets': random.randint(1, 50),
            'total_length_fwd_packets': packet_size,
            'total_length_bwd_packets': random.randint(64, 1500),
            
            # Packet length features
            'fwd_packet_length_max': packet_size,
            'fwd_packet_length_min': max(64, packet_size - random.randint(100, 500)),
            'fwd_packet_length_mean': packet_size * random.uniform(0.7, 1.0),
            'fwd_packet_length_std': random.uniform(0, 200),
            
            # Flow rate features
            'flow_bytes_per_second': random.uniform(100, 100000),
            'flow_packets_per_second': random.uniform(1, 1000),
            
            # Inter-arrival time features
            'flow_iat_mean': random.uniform(0.001, 1.0),
            'flow_iat_std': random.uniform(0.001, 0.5),
            'flow_iat_max': random.uniform(0.1, 5.0),
            
            # Flag features (for TCP)
            'fwd_psh_flags': random.randint(0, 5),
            'bwd_psh_flags': random.randint(0, 5),
            'fwd_urg_flags': random.randint(0, 2),
            'bwd_urg_flags': random.randint(0, 2),
            
            # Header features
            'fwd_header_length': random.randint(20, 60),
            'bwd_header_length': random.randint(20, 60),
            
            # Port and protocol
            'source_port': src_port,
            'destination_port': dst_port,
            'protocol': 6 if protocol == 'TCP' else 17 if protocol == 'UDP' else 1,
            
            # Additional features
            'packet_size': packet_size,
            'packets_per_second': random.uniform(1, 500),
            'bytes_per_second': random.uniform(100, 50000),
        }
        
        return features
    
    def start_capture(self, interface: Optional[str] = None):
        """Start packet capture."""
        if self.is_capturing:
            logger.warning("Capture already running")
            return
        
        self.is_capturing = True
        self.statistics['start_time'] = datetime.utcnow()
        
        if self.mode == 'simulation':
            self.capture_thread = threading.Thread(target=self._simulation_loop)
            self.capture_thread.daemon = True
            self.capture_thread.start()
            logger.info("Simulation capture started")
        else:
            # In production, this would use Scapy
            logger.info("Live capture would start here with Scapy")
    
    def stop_capture(self):
        """Stop packet capture."""
        self.is_capturing = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        logger.info("Capture stopped")
    
    def _simulation_loop(self):
        """Main simulation loop - generates packets continuously."""
        while self.is_capturing:
            try:
                # Determine if this packet is part of a threat (30% chance)
                is_threat = random.random() < 0.3
                
                # Generate packet
                packet = self.generate_packet(is_threat=is_threat)
                
                # Update statistics
                self._update_statistics(packet)
                
                # Notify callbacks
                for callback in self.callbacks:
                    try:
                        callback(packet, is_threat)
                    except Exception as e:
                        logger.error(f"Callback error: {e}")
                
                # Variable delay for realistic timing
                time.sleep(random.uniform(0.1, 0.5))
                
            except Exception as e:
                logger.error(f"Simulation error: {e}")
                time.sleep(1)
    
    def _update_statistics(self, packet: PacketData):
        """Update capture statistics."""
        self.statistics['total_packets'] += 1
        
        proto = packet.protocol.upper()
        if proto == 'TCP':
            self.statistics['tcp_packets'] += 1
        elif proto == 'UDP':
            self.statistics['udp_packets'] += 1
        elif proto == 'ICMP':
            self.statistics['icmp_packets'] += 1
        else:
            self.statistics['other_packets'] += 1
    
    def get_statistics(self) -> Dict:
        """Get current capture statistics."""
        stats = self.statistics.copy()
        if stats['start_time']:
            stats['uptime_seconds'] = (datetime.utcnow() - stats['start_time']).total_seconds()
        else:
            stats['uptime_seconds'] = 0
        return stats
    
    def get_network_io(self) -> Dict:
        """Get current network I/O statistics."""
        try:
            net_io = psutil.net_io_counters()
            return {
                'bytes_sent': net_io.bytes_sent,
                'bytes_recv': net_io.bytes_recv,
                'packets_sent': net_io.packets_sent,
                'packets_recv': net_io.packets_recv,
                'errors_in': net_io.errin,
                'errors_out': net_io.errout,
                'drop_in': net_io.dropin,
                'drop_out': net_io.dropout
            }
        except Exception as e:
            logger.error(f"Error getting network IO: {e}")
            return {}


# Singleton instance
_capture_service = None

def get_capture_service(mode: str = 'simulation') -> PacketCaptureService:
    """Get or create packet capture service singleton."""
    global _capture_service
    if _capture_service is None:
        _capture_service = PacketCaptureService(mode=mode)
    return _capture_service
