"""
NetGuard AI - Database Models
SQLAlchemy models for threat logging, traffic statistics, and system configuration.
"""
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json

db = SQLAlchemy()


class ThreatLog(db.Model):
    """Threat detection log - stores all AI-classified network threats."""
    
    __tablename__ = 'threat_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    threat_id = db.Column(db.String(50), unique=True, nullable=False)
    
    # Classification
    threat_type = db.Column(db.String(50), nullable=False)  # DDoS, Port Scan, Brute Force, MITM, Normal
    severity = db.Column(db.String(20), nullable=False)  # critical, high, medium, low
    confidence = db.Column(db.Float, nullable=False)  # 0.0 to 1.0
    
    # Network Details
    source_ip = db.Column(db.String(45), nullable=False)  # IPv6 max 45 chars
    destination_ip = db.Column(db.String(45), nullable=False)
    source_port = db.Column(db.Integer)
    destination_port = db.Column(db.Integer)
    protocol = db.Column(db.String(10))  # TCP, UDP, ICMP
    packet_size = db.Column(db.Integer)
    
    # GeoIP
    country = db.Column(db.String(100))
    country_code = db.Column(db.String(3))
    city = db.Column(db.String(100))
    latitude = db.Column(db.Float)
    longitude = db.Column(db.Float)
    
    # ML Features (stored as JSON for analysis)
    features = db.Column(db.Text)  # JSON string of extracted features
    
    # Status
    status = db.Column(db.String(20), default='active')  # active, resolved, false_positive
    resolved_at = db.Column(db.DateTime)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def to_dict(self):
        """Serialize threat log to dictionary."""
        return {
            'id': self.id,
            'threat_id': self.threat_id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'type': self.threat_type,
            'severity': self.severity,
            'confidence': round(self.confidence * 100, 2),
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'source_port': self.source_port,
            'destination_port': self.destination_port,
            'protocol': self.protocol,
            'packet_size': self.packet_size,
            'country': self.country,
            'country_code': self.country_code,
            'city': self.city,
            'latitude': self.latitude,
            'longitude': self.longitude,
            'status': self.status,
            'features': json.loads(self.features) if self.features else None,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
    
    def __repr__(self):
        return f'<ThreatLog {self.threat_id}: {self.threat_type} from {self.source_ip}>'


class TrafficStatistic(db.Model):
    """Traffic statistics - aggregated network traffic metrics."""
    
    __tablename__ = 'traffic_statistics'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    # Packet counts
    total_packets = db.Column(db.Integer, default=0)
    tcp_packets = db.Column(db.Integer, default=0)
    udp_packets = db.Column(db.Integer, default=0)
    icmp_packets = db.Column(db.Integer, default=0)
    other_packets = db.Column(db.Integer, default=0)
    
    # Threat counts
    total_threats = db.Column(db.Integer, default=0)
    ddos_count = db.Column(db.Integer, default=0)
    port_scan_count = db.Column(db.Integer, default=0)
    brute_force_count = db.Column(db.Integer, default=0)
    mitm_count = db.Column(db.Integer, default=0)
    
    # Bandwidth (Mbps)
    bandwidth_in = db.Column(db.Float, default=0.0)
    bandwidth_out = db.Column(db.Float, default=0.0)
    
    # Connections
    active_connections = db.Column(db.Integer, default=0)
    new_connections = db.Column(db.Integer, default=0)
    closed_connections = db.Column(db.Integer, default=0)
    
    def to_dict(self):
        """Serialize traffic statistics to dictionary."""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'total_packets': self.total_packets,
            'protocols': {
                'tcp': self.tcp_packets,
                'udp': self.udp_packets,
                'icmp': self.icmp_packets,
                'other': self.other_packets
            },
            'total_threats': self.total_threats,
            'attack_types': {
                'ddos': self.ddos_count,
                'port_scan': self.port_scan_count,
                'brute_force': self.brute_force_count,
                'mitm': self.mitm_count
            },
            'bandwidth': {
                'in': round(self.bandwidth_in, 2),
                'out': round(self.bandwidth_out, 2)
            },
            'connections': {
                'active': self.active_connections,
                'new': self.new_connections,
                'closed': self.closed_connections
            }
        }


class Alert(db.Model):
    """Alert system - stores triggered security alerts."""
    
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.String(50), unique=True, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    # Alert details
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    alert_type = db.Column(db.String(20), nullable=False)  # error, warning, success, info
    severity = db.Column(db.String(20), nullable=False)  # critical, high, medium, low
    
    # Related threat
    threat_id = db.Column(db.String(50), db.ForeignKey('threat_logs.threat_id'))
    
    # Status
    is_read = db.Column(db.Boolean, default=False)
    is_acknowledged = db.Column(db.Boolean, default=False)
    acknowledged_by = db.Column(db.String(100))
    acknowledged_at = db.Column(db.DateTime)
    
    # Notification
    notification_sent = db.Column(db.Boolean, default=False)
    notification_method = db.Column(db.String(50))  # websocket, email, sms
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def to_dict(self):
        """Serialize alert to dictionary."""
        return {
            'id': self.id,
            'alert_id': self.alert_id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'title': self.title,
            'message': self.message,
            'type': self.alert_type,
            'severity': self.severity,
            'threat_id': self.threat_id,
            'is_read': self.is_read,
            'is_acknowledged': self.is_acknowledged,
            'acknowledged_by': self.acknowledged_by,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


class SystemHealth(db.Model):
    """System health metrics - tracks server resource usage."""
    
    __tablename__ = 'system_health'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    # CPU
    cpu_percent = db.Column(db.Float, default=0.0)
    cpu_count = db.Column(db.Integer)
    cpu_frequency = db.Column(db.Float)
    
    # Memory
    memory_percent = db.Column(db.Float, default=0.0)
    memory_used_mb = db.Column(db.Float)
    memory_total_mb = db.Column(db.Float)
    
    # Disk
    disk_percent = db.Column(db.Float, default=0.0)
    disk_used_gb = db.Column(db.Float)
    disk_total_gb = db.Column(db.Float)
    
    # Network I/O
    network_bytes_sent = db.Column(db.BigInteger)
    network_bytes_recv = db.Column(db.BigInteger)
    network_packets_sent = db.Column(db.BigInteger)
    network_packets_recv = db.Column(db.BigInteger)
    
    # Process
    process_cpu_percent = db.Column(db.Float)
    process_memory_mb = db.Column(db.Float)
    thread_count = db.Column(db.Integer)
    
    def to_dict(self):
        """Serialize system health to dictionary."""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'cpu': {
                'percent': round(self.cpu_percent, 1),
                'count': self.cpu_count,
                'frequency': self.cpu_frequency
            },
            'memory': {
                'percent': round(self.memory_percent, 1),
                'used_mb': round(self.memory_used_mb, 2) if self.memory_used_mb else None,
                'total_mb': round(self.memory_total_mb, 2) if self.memory_total_mb else None
            },
            'disk': {
                'percent': round(self.disk_percent, 1),
                'used_gb': round(self.disk_used_gb, 2) if self.disk_used_gb else None,
                'total_gb': round(self.disk_total_gb, 2) if self.disk_total_gb else None
            },
            'network_io': {
                'bytes_sent': self.network_bytes_sent,
                'bytes_recv': self.network_bytes_recv,
                'packets_sent': self.network_packets_sent,
                'packets_recv': self.network_packets_recv
            },
            'process': {
                'cpu_percent': round(self.process_cpu_percent, 2) if self.process_cpu_percent else None,
                'memory_mb': round(self.process_memory_mb, 2) if self.process_memory_mb else None,
                'thread_count': self.thread_count
            }
        }


class ModelPerformance(db.Model):
    """AI Model performance metrics - tracks ML model accuracy over time."""
    
    __tablename__ = 'model_performance'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    # Model info
    model_version = db.Column(db.String(20), default='1.0.0')
    dataset_used = db.Column(db.String(100))
    
    # Metrics
    accuracy = db.Column(db.Float, default=0.0)
    precision = db.Column(db.Float, default=0.0)
    recall = db.Column(db.Float, default=0.0)
    f1_score = db.Column(db.Float, default=0.0)
    
    # Classification report
    true_positives = db.Column(db.Integer, default=0)
    false_positives = db.Column(db.Integer, default=0)
    true_negatives = db.Column(db.Integer, default=0)
    false_negatives = db.Column(db.Integer, default=0)
    
    # Per-class metrics (stored as JSON)
    class_metrics = db.Column(db.Text)  # JSON
    
    # Training info
    training_samples = db.Column(db.Integer)
    test_samples = db.Column(db.Integer)
    training_time_seconds = db.Column(db.Float)
    
    def to_dict(self):
        """Serialize model performance to dictionary."""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'model_version': self.model_version,
            'dataset_used': self.dataset_used,
            'accuracy': round(self.accuracy, 4),
            'precision': round(self.precision, 4),
            'recall': round(self.recall, 4),
            'f1_score': round(self.f1_score, 4),
            'confusion_matrix': {
                'true_positives': self.true_positives,
                'false_positives': self.false_positives,
                'true_negatives': self.true_negatives,
                'false_negatives': self.false_negatives
            },
            'class_metrics': json.loads(self.class_metrics) if self.class_metrics else None,
            'training_info': {
                'samples': self.training_samples,
                'test_samples': self.test_samples,
                'training_time_seconds': self.training_time_seconds
            }
        }


class BlockedIP(db.Model):
    """Blocked IP addresses - stores IPs that have been blocked."""
    
    __tablename__ = 'blocked_ips'
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    
    # Block details
    reason = db.Column(db.String(200))
    threat_type = db.Column(db.String(50))
    blocked_at = db.Column(db.DateTime, default=datetime.utcnow)
    blocked_by = db.Column(db.String(50), default='system')  # system, admin, auto
    
    # Expiry
    expires_at = db.Column(db.DateTime)
    is_permanent = db.Column(db.Boolean, default=False)
    
    # Status
    is_active = db.Column(db.Boolean, default=True)
    unblocked_at = db.Column(db.DateTime)
    unblock_reason = db.Column(db.String(200))
    
    # Stats
    threat_count = db.Column(db.Integer, default=1)
    last_threat_at = db.Column(db.DateTime)
    
    def to_dict(self):
        """Serialize blocked IP to dictionary."""
        return {
            'id': self.id,
            'ip_address': self.ip_address,
            'reason': self.reason,
            'threat_type': self.threat_type,
            'blocked_at': self.blocked_at.isoformat() if self.blocked_at else None,
            'blocked_by': self.blocked_by,
            'expires_at': self.expires_at.isoformat() if self.expires_at else None,
            'is_permanent': self.is_permanent,
            'is_active': self.is_active,
            'threat_count': self.threat_count
        }
