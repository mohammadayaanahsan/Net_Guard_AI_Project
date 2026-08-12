"""
NetGuard AI - System Monitor Service
Monitors server resources and network interface statistics.
"""
import os
import psutil
import logging
import time
from datetime import datetime
from typing import Dict, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class SystemStats:
    """System resource statistics."""
    timestamp: str
    cpu_percent: float
    memory_percent: float
    memory_used_mb: float
    memory_total_mb: float
    disk_percent: float
    disk_used_gb: float
    disk_total_gb: float
    network_io: Dict
    active_connections: int
    uptime_seconds: float
    
    def to_dict(self):
        return {
            'timestamp': self.timestamp,
            'cpu': {
                'percent': round(self.cpu_percent, 1),
                'count': psutil.cpu_count()
            },
            'memory': {
                'percent': round(self.memory_percent, 1),
                'used_mb': round(self.memory_used_mb, 2),
                'total_mb': round(self.memory_total_mb, 2)
            },
            'disk': {
                'percent': round(self.disk_percent, 1),
                'used_gb': round(self.disk_used_gb, 2),
                'total_gb': round(self.disk_total_gb, 2)
            },
            'network_io': self.network_io,
            'active_connections': self.active_connections,
            'uptime_seconds': round(self.uptime_seconds, 2)
        }


class SystemMonitorService:
    """
    Monitors system resources and provides health metrics.
    
    Tracks:
    - CPU usage and frequency
    - Memory utilization
    - Disk usage
    - Network I/O statistics
    - Active connections
    - System uptime
    """
    
    def __init__(self):
        """Initialize system monitor."""
        self.start_time = datetime.utcnow()
        self.stats_history = []
        self.max_history = 100
        logger.info("SystemMonitorService initialized")
    
    def get_system_stats(self) -> SystemStats:
        """
        Get current system statistics.
        
        Returns:
            SystemStats object with current metrics
        """
        try:
            # CPU
            cpu_percent = psutil.cpu_percent(interval=0.1)
            
            # Memory
            memory = psutil.virtual_memory()
            memory_used_mb = memory.used / (1024 * 1024)
            memory_total_mb = memory.total / (1024 * 1024)
            
            # Disk
            disk = psutil.disk_usage('/')
            disk_used_gb = disk.used / (1024 * 1024 * 1024)
            disk_total_gb = disk.total / (1024 * 1024 * 1024)
            
            # Network I/O
            net_io = psutil.net_io_counters()
            network_io = {
                'bytes_sent': net_io.bytes_sent,
                'bytes_recv': net_io.bytes_recv,
                'packets_sent': net_io.packets_sent,
                'packets_recv': net_io.packets_recv,
                'errin': net_io.errin,
                'errout': net_io.errout,
                'dropin': net_io.dropin,
                'dropout': net_io.dropout
            }
            
            # Active connections
            try:
                connections = len(psutil.net_connections())
            except (psutil.AccessDenied, PermissionError):
                connections = 0
            
            # Uptime
            uptime = (datetime.utcnow() - self.start_time).total_seconds()
            
            stats = SystemStats(
                timestamp=datetime.utcnow().isoformat(),
                cpu_percent=cpu_percent,
                memory_percent=memory.percent,
                memory_used_mb=memory_used_mb,
                memory_total_mb=memory_total_mb,
                disk_percent=disk.percent,
                disk_used_gb=disk_used_gb,
                disk_total_gb=disk_total_gb,
                network_io=network_io,
                active_connections=connections,
                uptime_seconds=uptime
            )
            
            # Store in history
            self.stats_history.append(stats)
            if len(self.stats_history) > self.max_history:
                self.stats_history = self.stats_history[-self.max_history:]
            
            return stats
            
        except Exception as e:
            logger.error(f"Error getting system stats: {e}")
            # Return default stats on error
            return SystemStats(
                timestamp=datetime.utcnow().isoformat(),
                cpu_percent=0.0,
                memory_percent=0.0,
                memory_used_mb=0.0,
                memory_total_mb=0.0,
                disk_percent=0.0,
                disk_used_gb=0.0,
                disk_total_gb=0.0,
                network_io={},
                active_connections=0,
                uptime_seconds=0.0
            )
    
    def get_network_interfaces(self) -> Dict:
        """Get network interface statistics."""
        try:
            interfaces = {}
            for name, stats in psutil.net_if_stats().items():
                interfaces[name] = {
                    'is_up': stats.isup,
                    'speed_mbps': stats.speed,
                    'mtu': stats.mtu
                }
            
            # Add I/O counters
            for name, counters in psutil.net_io_counters(pernic=True).items():
                if name in interfaces:
                    interfaces[name]['bytes_sent'] = counters.bytes_sent
                    interfaces[name]['bytes_recv'] = counters.bytes_recv
                    interfaces[name]['packets_sent'] = counters.packets_sent
                    interfaces[name]['packets_recv'] = counters.packets_recv
            
            return interfaces
            
        except Exception as e:
            logger.error(f"Error getting network interfaces: {e}")
            return {}
    
    def get_process_info(self) -> Dict:
        """Get current process information."""
        try:
            process = psutil.Process(os.getpid())
            
            return {
                'pid': process.pid,
                'name': process.name(),
                'cpu_percent': process.cpu_percent(interval=0.1),
                'memory_mb': process.memory_info().rss / (1024 * 1024),
                'threads': process.num_threads(),
                'connections': len(process.connections()),
                'uptime_seconds': (datetime.utcnow() - datetime.fromtimestamp(process.create_time())).total_seconds()
            }
            
        except Exception as e:
            logger.error(f"Error getting process info: {e}")
            return {}
    
    def get_health_status(self) -> Dict:
        """
        Get overall health status.
        
        Returns:
            Dictionary with health indicators
        """
        stats = self.get_system_stats()
        
        # Determine health status
        cpu_status = 'healthy' if stats.cpu_percent < 80 else 'warning' if stats.cpu_percent < 95 else 'critical'
        memory_status = 'healthy' if stats.memory_percent < 80 else 'warning' if stats.memory_percent < 95 else 'critical'
        disk_status = 'healthy' if stats.disk_percent < 80 else 'warning' if stats.disk_percent < 95 else 'critical'
        
        overall = 'healthy'
        if cpu_status == 'critical' or memory_status == 'critical' or disk_status == 'critical':
            overall = 'critical'
        elif cpu_status == 'warning' or memory_status == 'warning' or disk_status == 'warning':
            overall = 'warning'
        
        return {
            'status': overall,
            'components': {
                'cpu': {
                    'status': cpu_status,
                    'value': round(stats.cpu_percent, 1)
                },
                'memory': {
                    'status': memory_status,
                    'value': round(stats.memory_percent, 1)
                },
                'disk': {
                    'status': disk_status,
                    'value': round(stats.disk_percent, 1)
                }
            },
            'uptime_seconds': round(stats.uptime_seconds, 2),
            'active_connections': stats.active_connections
        }
    
    def get_history(self, limit: int = 20) -> list:
        """Get historical system stats."""
        return [stats.to_dict() for stats in self.stats_history[-limit:]]


# Singleton
_system_monitor = None

def get_system_monitor() -> SystemMonitorService:
    """Get or create system monitor singleton."""
    global _system_monitor
    if _system_monitor is None:
        _system_monitor = SystemMonitorService()
    return _system_monitor
