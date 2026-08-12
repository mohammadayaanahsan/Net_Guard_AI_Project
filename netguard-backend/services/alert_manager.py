"""
NetGuard AI - Alert Manager Service
Manages security alerts, notifications, and threshold-based alerting.
"""
import uuid
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict

logger = logging.getLogger(__name__)


@dataclass
class SecurityAlert:
    """Represents a security alert."""
    alert_id: str
    timestamp: datetime
    title: str
    message: str
    alert_type: str  # error, warning, success, info
    severity: str  # critical, high, medium, low
    threat_id: Optional[str] = None
    source_ip: Optional[str] = None
    
    def to_dict(self):
        return {
            'alert_id': self.alert_id,
            'timestamp': self.timestamp.isoformat(),
            'title': self.title,
            'message': self.message,
            'type': self.alert_type,
            'severity': self.severity,
            'threat_id': self.threat_id,
            'source_ip': self.source_ip
        }


class AlertManagerService:
    """
    Manages security alerts with threshold-based triggering.
    
    Features:
    - Automatic alert generation based on threat severity
    - Rate limiting to prevent alert fatigue
    - Alert acknowledgment and resolution tracking
    - Configurable thresholds for different alert types
    """
    
    # Alert thresholds
    CRITICAL_THRESHOLD = 0.9
    HIGH_THRESHOLD = 0.75
    MEDIUM_THRESHOLD = 0.5
    
    # Rate limiting (minimum seconds between same-type alerts)
    ALERT_COOLDOWN = {
        'critical': 10,  # 10 seconds
        'high': 30,      # 30 seconds
        'medium': 120,   # 2 minutes
        'low': 300       # 5 minutes
    }
    
    # Maximum alerts to keep in memory
    MAX_ALERTS = 100
    
    def __init__(self):
        """Initialize alert manager."""
        self.alerts: List[SecurityAlert] = []
        self.last_alert_time: Dict[str, datetime] = {}
        self.thresholds = {
            'critical': float(self.CRITICAL_THRESHOLD),
            'high': float(self.HIGH_THRESHOLD),
            'medium': float(self.MEDIUM_THRESHOLD)
        }
        self.total_triggered = 0
        self.total_acknowledged = 0
        logger.info("AlertManagerService initialized")
    
    def should_alert(self, severity: str) -> bool:
        """
        Check if an alert should be triggered based on rate limiting.
        
        Args:
            severity: Alert severity level
            
        Returns:
            True if alert should be triggered
        """
        now = datetime.utcnow()
        last_time = self.last_alert_time.get(severity)
        
        if last_time is None:
            return True
        
        cooldown = self.ALERT_COOLDOWN.get(severity, 60)
        elapsed = (now - last_time).total_seconds()
        
        return elapsed >= cooldown
    
    def create_alert(self, threat_type: str, severity: str, confidence: float,
                     source_ip: str, threat_id: str) -> Optional[SecurityAlert]:
        """
        Create a new security alert.
        
        Args:
            threat_type: Type of threat detected
            severity: Severity level
            confidence: AI confidence score
            source_ip: Source IP address
            threat_id: Associated threat ID
            
        Returns:
            SecurityAlert if created, None if rate limited
        """
        # Check rate limiting
        if not self.should_alert(severity):
            logger.debug(f"Alert rate limited for severity: {severity}")
            return None
        
        # Generate alert
        alert = SecurityAlert(
            alert_id=f"ALERT-{uuid.uuid4().hex[:8].upper()}",
            timestamp=datetime.utcnow(),
            title=self._generate_title(threat_type, severity),
            message=self._generate_message(threat_type, severity, confidence, source_ip),
            alert_type=self._get_alert_type(severity),
            severity=severity,
            threat_id=threat_id,
            source_ip=source_ip
        )
        
        # Store alert
        self.alerts.insert(0, alert)
        self.last_alert_time[severity] = datetime.utcnow()
        self.total_triggered += 1
        
        # Trim old alerts
        if len(self.alerts) > self.MAX_ALERTS:
            self.alerts = self.alerts[:self.MAX_ALERTS]
        
        logger.info(f"Alert created: {alert.alert_id} - {alert.title}")
        return alert
    
    def _generate_title(self, threat_type: str, severity: str) -> str:
        """Generate alert title."""
        titles = {
            'DDoS': {
                'critical': 'CRITICAL: DDoS Attack Detected',
                'high': 'HIGH: Potential DDoS Attack',
                'medium': 'Medium: Unusual Traffic Pattern',
                'low': 'Low: Elevated Traffic'
            },
            'Port Scan': {
                'critical': 'CRITICAL: Aggressive Port Scan',
                'high': 'HIGH: Port Scan Detected',
                'medium': 'Medium: Suspicious Port Activity',
                'low': 'Low: Port Probe'
            },
            'Brute Force': {
                'critical': 'CRITICAL: Brute Force Attack',
                'high': 'HIGH: Login Attack Detected',
                'medium': 'Medium: Failed Login Attempts',
                'low': 'Low: Unusual Login Pattern'
            },
            'MITM': {
                'critical': 'CRITICAL: Man-in-the-Middle Attack',
                'high': 'HIGH: Suspicious Network Behavior',
                'medium': 'Medium: Potential MITM Indicators',
                'low': 'Low: Network Anomaly'
            },
            'Normal': {
                'low': 'Info: Normal Traffic Pattern'
            }
        }
        
        return titles.get(threat_type, {}).get(severity, f'{severity.upper()}: {threat_type} Detected')
    
    def _generate_message(self, threat_type: str, severity: str, 
                          confidence: float, source_ip: str) -> str:
        """Generate alert message."""
        messages = {
            'DDoS': f'Distributed Denial of Service attack detected from {source_ip}. '
                    f'AI confidence: {confidence:.1%}. Immediate action recommended.',
            'Port Scan': f'Port scanning activity detected from {source_ip}. '
                        f'AI confidence: {confidence:.1%}. Review firewall rules.',
            'Brute Force': f'Brute force login attempt from {source_ip}. '
                          f'AI confidence: {confidence:.1%}. Consider blocking IP.',
            'MITM': f'Man-in-the-Middle attack indicators from {source_ip}. '
                   f'AI confidence: {confidence:.1%}. Verify network integrity.',
            'Normal': f'Traffic from {source_ip} classified as normal. '
                     f'AI confidence: {confidence:.1%}.'
        }
        
        return messages.get(threat_type, f'{threat_type} detected from {source_ip} with {confidence:.1%} confidence.')
    
    def _get_alert_type(self, severity: str) -> str:
        """Map severity to alert type."""
        mapping = {
            'critical': 'error',
            'high': 'warning',
            'medium': 'warning',
            'low': 'info'
        }
        return mapping.get(severity, 'info')
    
    def get_recent_alerts(self, limit: int = 20, 
                          severity_filter: Optional[str] = None) -> List[Dict]:
        """
        Get recent alerts.
        
        Args:
            limit: Maximum number of alerts
            severity_filter: Filter by severity
            
        Returns:
            List of alert dictionaries
        """
        alerts = self.alerts
        
        if severity_filter:
            alerts = [a for a in alerts if a.severity == severity_filter]
        
        return [alert.to_dict() for alert in alerts[:limit]]
    
    def get_alert_stats(self) -> Dict:
        """Get alert statistics."""
        severity_counts = {}
        for alert in self.alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        
        return {
            'total_triggered': self.total_triggered,
            'total_acknowledged': self.total_acknowledged,
            'active_alerts': len(self.alerts),
            'severity_breakdown': severity_counts,
            'thresholds': self.thresholds,
            'last_alert_times': {
                sev: dt.isoformat() if dt else None
                for sev, dt in self.last_alert_time.items()
            }
        }
    
    def acknowledge_alert(self, alert_id: str, acknowledged_by: str = 'admin') -> bool:
        """
        Acknowledge an alert.
        
        Args:
            alert_id: ID of alert to acknowledge
            acknowledged_by: Who acknowledged it
            
        Returns:
            True if acknowledged successfully
        """
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                self.total_acknowledged += 1
                logger.info(f"Alert {alert_id} acknowledged by {acknowledged_by}")
                return True
        return False
    
    def clear_alerts(self, severity: Optional[str] = None):
        """
        Clear alerts.
        
        Args:
            severity: Only clear alerts of this severity, or all if None
        """
        if severity:
            self.alerts = [a for a in self.alerts if a.severity != severity]
        else:
            self.alerts = []
        logger.info(f"Alerts cleared (severity: {severity or 'all'})")
    
    def update_thresholds(self, thresholds: Dict[str, float]):
        """
        Update alert thresholds.
        
        Args:
            thresholds: Dictionary of severity -> threshold value
        """
        self.thresholds.update(thresholds)
        logger.info(f"Thresholds updated: {self.thresholds}")
    
    def check_threshold(self, value: float) -> Optional[str]:
        """
        Check if a value exceeds any alert threshold.
        
        Args:
            value: Value to check (typically confidence score)
            
        Returns:
            Severity level if threshold exceeded, None otherwise
        """
        if value >= self.thresholds['critical']:
            return 'critical'
        elif value >= self.thresholds['high']:
            return 'high'
        elif value >= self.thresholds['medium']:
            return 'medium'
        return None


# Singleton
_alert_manager = None

def get_alert_manager() -> AlertManagerService:
    """Get or create alert manager singleton."""
    global _alert_manager
    if _alert_manager is None:
        _alert_manager = AlertManagerService()
    return _alert_manager
