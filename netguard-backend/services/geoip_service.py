"""
NetGuard AI - GeoIP Service
Provides geographic location lookup for IP addresses.
Uses MaxMind GeoIP2 database when available, falls back to simulation.
"""
import os
import logging
import random
from typing import Dict, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class GeoLocation:
    """Geographic location data for an IP address."""
    ip_address: str
    country: str
    country_code: str
    city: str
    latitude: float
    longitude: float
    timezone: str
    isp: str
    is_vpn: bool
    is_proxy: bool
    threat_score: float  # 0.0 to 1.0 based on reputation
    
    def to_dict(self):
        return {
            'ip_address': self.ip_address,
            'country': self.country,
            'country_code': self.country_code,
            'city': self.city,
            'latitude': self.latitude,
            'longitude': self.longitude,
            'timezone': self.timezone,
            'isp': self.isp,
            'is_vpn': self.is_vpn,
            'is_proxy': self.is_proxy,
            'threat_score': round(self.threat_score, 4)
        }


class GeoIPService:
    """
    GeoIP lookup service.
    
    In production:
    - Uses MaxMind GeoLite2 database
    - Provides accurate geolocation
    
    In demo mode:
    - Simulates realistic geolocation data
    - Includes threat scoring for known malicious regions
    """
    
    # Known IP-to-location mappings for demo
    DEMO_IP_LOCATIONS = {
        # China
        '103.235.': {'country': 'China', 'code': 'CN', 'city': 'Beijing', 'lat': 39.9042, 'lng': 116.4074},
        '202.108.': {'country': 'China', 'code': 'CN', 'city': 'Shanghai', 'lat': 31.2304, 'lng': 121.4737},
        # Russia
        '185.220.': {'country': 'Russia', 'code': 'RU', 'city': 'Moscow', 'lat': 55.7558, 'lng': 37.6173},
        '91.224.': {'country': 'Russia', 'code': 'RU', 'city': 'St. Petersburg', 'lat': 59.9311, 'lng': 30.3609},
        # North Korea
        '175.45.': {'country': 'North Korea', 'code': 'KP', 'city': 'Pyongyang', 'lat': 39.0392, 'lng': 125.7625},
        # Iran
        '5.1.': {'country': 'Iran', 'code': 'IR', 'city': 'Tehran', 'lat': 35.6892, 'lng': 51.3890},
        # USA
        '192.168.': {'country': 'Local Network', 'code': 'LO', 'city': 'Internal', 'lat': 37.7749, 'lng': -122.4194},
        '8.8.8.': {'country': 'USA', 'code': 'US', 'city': 'Mountain View', 'lat': 37.3861, 'lng': -122.0839},
        '1.1.1.': {'country': 'USA', 'code': 'US', 'city': 'San Francisco', 'lat': 37.7749, 'lng': -122.4194},
        # UK
        '185.107.': {'country': 'UK', 'code': 'GB', 'city': 'London', 'lat': 51.5074, 'lng': -0.1278},
        # Brazil
        '189.6.': {'country': 'Brazil', 'code': 'BR', 'city': 'São Paulo', 'lat': -23.5505, 'lng': -46.6333},
        # India
        '103.21.': {'country': 'India', 'code': 'IN', 'city': 'Mumbai', 'lat': 19.0760, 'lng': 72.8777},
        # Germany
        '185.220.101.': {'country': 'Germany', 'code': 'DE', 'city': 'Frankfurt', 'lat': 50.1109, 'lng': 8.6821},
        # Romania
        '31.14.': {'country': 'Romania', 'code': 'RO', 'city': 'Bucharest', 'lat': 44.4268, 'lng': 26.1025},
        # Anonymous Proxies
        '185.220.100.': {'country': 'Netherlands', 'code': 'NL', 'city': 'Amsterdam', 'lat': 52.3676, 'lng': 4.9041},
    }
    
    # Countries with higher threat scores
    HIGH_THREAT_COUNTRIES = ['CN', 'RU', 'KP', 'IR', 'RO']
    MEDIUM_THREAT_COUNTRIES = ['BR', 'IN', 'NL']
    
    # ISPs for simulation
    ISPS = [
        'China Telecom', 'Rostelecom', 'Airtel', 'Vodafone',
        'AT&T', 'Verizon', 'Comcast', 'British Telecom',
        'Deutsche Telekom', 'Orange', 'Telefonica', 'NTT'
    ]
    
    def __init__(self, db_path: Optional[str] = None):
        """
        Initialize GeoIP service.
        
        Args:
            db_path: Path to MaxMind GeoIP2 database file
        """
        self.db_path = db_path or os.environ.get('GEOIP_DB_PATH', 'models/geoip/GeoLite2-City.mmdb')
        self.reader = None
        self._load_database()
    
    def _load_database(self):
        """Load MaxMind GeoIP2 database if available."""
        try:
            import geoip2.database
            if os.path.exists(self.db_path):
                self.reader = geoip2.database.Reader(self.db_path)
                logger.info(f"GeoIP2 database loaded from {self.db_path}")
            else:
                logger.warning(f"GeoIP2 database not found at {self.db_path}. Using simulation mode.")
        except ImportError:
            logger.warning("geoip2 library not installed. Using simulation mode.")
        except Exception as e:
            logger.error(f"Error loading GeoIP2 database: {e}")
    
    def lookup(self, ip_address: str) -> GeoLocation:
        """
        Look up geographic location for an IP address.
        
        Args:
            ip_address: IP address to lookup
            
        Returns:
            GeoLocation object with location data
        """
        # Try real GeoIP2 lookup
        if self.reader:
            try:
                return self._real_lookup(ip_address)
            except Exception as e:
                logger.error(f"Real GeoIP lookup failed: {e}")
        
        # Fall back to simulation
        return self._simulated_lookup(ip_address)
    
    def _real_lookup(self, ip_address: str) -> GeoLocation:
        """Perform real GeoIP2 lookup."""
        import geoip2.database
        
        response = self.reader.city(ip_address)
        
        # Calculate threat score based on country
        country_code = response.country.iso_code or 'UN'
        threat_score = self._calculate_threat_score(country_code)
        
        return GeoLocation(
            ip_address=ip_address,
            country=response.country.name or 'Unknown',
            country_code=country_code,
            city=response.city.name or 'Unknown',
            latitude=response.location.latitude or 0.0,
            longitude=response.location.longitude or 0.0,
            timezone=response.location.time_zone or 'UTC',
            isp='Unknown',  # Requires ASN database
            is_vpn=False,
            is_proxy=False,
            threat_score=threat_score
        )
    
    def _simulated_lookup(self, ip_address: str) -> GeoLocation:
        """Simulate GeoIP lookup with realistic data."""
        # Check known IP ranges
        for prefix, location in self.DEMO_IP_LOCATIONS.items():
            if ip_address.startswith(prefix):
                country_code = location['code']
                return GeoLocation(
                    ip_address=ip_address,
                    country=location['country'],
                    country_code=country_code,
                    city=location['city'],
                    latitude=location['lat'] + random.uniform(-0.5, 0.5),
                    longitude=location['lng'] + random.uniform(-0.5, 0.5),
                    timezone='UTC+8' if country_code == 'CN' else 'UTC+3' if country_code == 'RU' else 'UTC',
                    isp=random.choice(self.ISPS),
                    is_vpn=country_code == 'NL' and random.random() < 0.7,
                    is_proxy=country_code in ['NL', 'RU'] and random.random() < 0.3,
                    threat_score=self._calculate_threat_score(country_code)
                )
        
        # Generate random location for unknown IPs
        countries = [
            ('USA', 'US', 37.0902, -95.7129),
            ('Germany', 'DE', 51.1657, 10.4515),
            ('UK', 'GB', 55.3781, -3.4360),
            ('France', 'FR', 46.2276, 2.2137),
            ('Japan', 'JP', 36.2048, 138.2529),
            ('South Korea', 'KR', 35.9078, 127.7669),
            ('Australia', 'AU', -25.2744, 133.7751),
            ('Canada', 'CA', 56.1304, -106.3468)
        ]
        
        country, code, base_lat, base_lng = random.choice(countries)
        
        return GeoLocation(
            ip_address=ip_address,
            country=country,
            country_code=code,
            city='Unknown',
            latitude=base_lat + random.uniform(-5, 5),
            longitude=base_lng + random.uniform(-5, 5),
            timezone='UTC',
            isp=random.choice(self.ISPS),
            is_vpn=False,
            is_proxy=False,
            threat_score=self._calculate_threat_score(code)
        )
    
    def _calculate_threat_score(self, country_code: str) -> float:
        """Calculate a threat score based on country reputation."""
        if country_code in self.HIGH_THREAT_COUNTRIES:
            return random.uniform(0.7, 0.99)
        elif country_code in self.MEDIUM_THREAT_COUNTRIES:
            return random.uniform(0.4, 0.7)
        elif country_code == 'LO':  # Local network
            return 0.0
        else:
            return random.uniform(0.0, 0.3)
    
    def batch_lookup(self, ip_addresses: list) -> Dict[str, GeoLocation]:
        """Look up multiple IP addresses."""
        results = {}
        for ip in ip_addresses:
            results[ip] = self.lookup(ip)
        return results
    
    def get_country_stats(self) -> Dict:
        """Get statistics about countries in threat database."""
        return {
            'high_threat_countries': self.HIGH_THREAT_COUNTRIES,
            'medium_threat_countries': self.MEDIUM_THREAT_COUNTRIES,
            'database_loaded': self.reader is not None,
            'database_path': self.db_path
        }


# Singleton
_geoip_service = None

def get_geoip_service(db_path: Optional[str] = None) -> GeoIPService:
    """Get or create GeoIP service singleton."""
    global _geoip_service
    if _geoip_service is None:
        _geoip_service = GeoIPService(db_path=db_path)
    return _geoip_service
