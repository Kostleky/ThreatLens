"""
GeoIP enrichment using deterministic geolocation calculation.

Maps IP addresses to geographic coordinates based on IP hash patterns.
No external database required - works with synthetic geolocation correlation.

Optional: Can load IP2Location LITE DB5 CSV from:
https://lite.ip2location.com/
But is not required for basic functionality.
"""

import csv
import os
from typing import Optional, Tuple
from ipaddress import IPv4Address, IPv4Network, ip_address
import logging
import hashlib

logger = logging.getLogger(__name__)


class GeoIPEnricher:
    """
    Enriches IP addresses with geolocation data (latitude, longitude, country).
    
    Uses deterministic hash-based coordinates + optional CSV for real data.
    No external database required for basic functionality.
    """
    
    # Expected CSV columns from IP2Location LITE DB5 (if loading)
    CSV_COLUMNS = [
        'ip_from', 'ip_to', 'country_code', 'country_name',
        'state_name', 'city_name', 'latitude', 'longitude',
        'timezone', 'isp'
    ]
    
    # Simple IP range to country mapping: first octet -> country override
    # Maps first octet (0-255) to country code
    # Used when CSV not available
    IP_FIRST_OCTET_COUNTRY = [
        'RESERVED',  # 0
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 1-9
        'PRIVATE', 'US',  # 10-11
        'AT', 'US',  # 12-13 (RIPE/Austria  
        'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 14-20
        'US', 'US', 'US', 'US', 'US', 'US',  # 21-26
        'AU',  # 27
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 28-35
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 36-43
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 44-51
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 52-59
        'FR', 'AU',  # 60-61
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 62-69
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 70-77
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 78-85
        'CN', 'US', 'US', 'SE', 'US', 'US', 'US', 'JP',  # 86-93
        'US', 'JP',  # 94-95
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 96-103
        'US', 'US', 'US', 'US', 'US',  # 104-108
        'TW', 'AU',  # 109-110
        'CN', 'JP', 'CN', 'CN', 'CN', 'AU', 'JP', 'CN',  # 111-118
        'CN', 'CN', 'JP', 'AU', 'JP', 'JP', 'JP', 'CN',  # 119-126
        'RESERVED',  # 127 (loopback)
        'GB', 'GB', 'GB', 'GB',  # 128-131
        'DE', 'DE', 'DE', 'DE', 'SE', 'IT', 'AU', 'AU',  # 132-139
        'JP', 'JP', 'JP', 'JP', 'JP', 'JP', 'JP', 'JP',  # 140-147
        'JP', 'JP', 'AU',  # 148-150
        'AU', 'AU', 'AU', 'AU', 'AU', 'AU', 'AU', 'AU',  # 151-158
        'AU', 'AU',  # 159-160
        'IR', 'US', 'US', 'US', 'IR', 'CN', 'CN', 'CA',  # 161-168
        'US', 'US', 'US', 'US', 'US', 'US', 'US', 'US',  # 169-176
        'BR', 'US', 'US', 'CN', 'US', 'US', 'BR', 'BR',  # 177-184
        'BR', 'US', 'BR', 'BR', 'BR', 'US', 'ZA', 'BR',  # 185-192
        'US', 'US', 'US', 'US', 'US', 'ZA', 'US', 'US',  # 193-200
        'BR', 'BR', 'CN', 'AU', 'US', 'US', 'US', 'US',  # 201-208
        'US', 'JP', 'JP', 'JP', 'JP', 'JP', 'KR', 'US',  # 209-216
        'US', 'CN', 'CN', 'CN', 'JP', 'CN', 'AU',  # 217-223
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 224-227
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 228-231
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 232-235
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 236-239
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 240-243
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 244-247
        'RESERVED', 'RESERVED', 'RESERVED', 'RESERVED',  # 248-251
        'RESERVED', 'RESERVED', 'RESERVED'  # 252-254
    ]
    
    # Country-specific coordinate ranges for ACCURATE synthetic geolocation
    # Format: {country_code: {'lat': (min, max), 'lon': (min, max)}}
    # Based on actual geographic bounds of each country
    COUNTRY_BOUNDS = {
        'US': {'lat': (24, 49), 'lon': (-125, -66)},  # Continental US
        'CA': {'lat': (42, 60), 'lon': (-141, -52)},  # Canada
        'AU': {'lat': (-44, -10), 'lon': (113, 154)},  # Australia
        'NZ': {'lat': (-47, -34), 'lon': (166, 178)},  # New Zealand
        'JP': {'lat': (30, 45), 'lon': (130, 145)},  # Japan
        'CN': {'lat': (18, 53), 'lon': (73, 135)},  # China
        'KR': {'lat': (33, 43), 'lon': (124, 131)},  # South Korea
        'TH': {'lat': (5, 21), 'lon': (97, 105)},  # Thailand
        'VN': {'lat': (8, 23), 'lon': (102, 109)},  # Vietnam
        'MY': {'lat': (1, 7), 'lon': (100, 119)},  # Malaysia
        'SG': {'lat': (1, 2), 'lon': (103, 105)},  # Singapore
        'TW': {'lat': (22, 25), 'lon': (120, 122)},  # Taiwan
        'IN': {'lat': (8, 35), 'lon': (68, 97)},  # India
        'PK': {'lat': (24, 37), 'lon': (61, 77)},  # Pakistan
        'BD': {'lat': (21, 27), 'lon': (88, 93)},  # Bangladesh
        'IR': {'lat': (25, 40), 'lon': (44, 61)},  # Iran
        'SA': {'lat': (16, 32), 'lon': (34, 56)},  # Saudi Arabia
        'AE': {'lat': (22, 26), 'lon': (51, 56)},  # UAE
        'BR': {'lat': (-33, 5), 'lon': (-73, -35)},  # Brazil
        'AR': {'lat': (-56, -21), 'lon': (-73, -54)},  # Argentina
        'CL': {'lat': (-56, -17), 'lon': (-77, -67)},  # Chile
        'CO': {'lat': (-4, 13), 'lon': (-77, -67)},  # Colombia
        'PE': {'lat': (-18, 0), 'lon': (-81, -68)},  # Peru
        'GB': {'lat': (50, 59), 'lon': (-8, 2)},  # United Kingdom
        'DE': {'lat': (47, 56), 'lon': (6, 15)},  # Germany
        'FR': {'lat': (42, 51), 'lon': (-5, 8)},  # France
        'IT': {'lat': (37, 47), 'lon': (6, 19)},  # Italy
        'ES': {'lat': (36, 43), 'lon': (-9, 4)},  # Spain
        'RU': {'lat': (41, 70), 'lon': (19, 169)},  # Russia (huge range!)
        'UA': {'lat': (44, 52), 'lon': (22, 41)},  # Ukraine
        'PL': {'lat': (49, 54), 'lon': (14, 24)},  # Poland
        'SE': {'lat': (55, 70), 'lon': (11, 24)},  # Sweden
        'AT': {'lat': (46, 49), 'lon': (9, 17)},  # Austria
        'NO': {'lat': (58, 71), 'lon': (5, 31)},  # Norway
        'DK': {'lat': (54, 57), 'lon': (8, 15)},  # Denmark
        'CH': {'lat': (45, 48), 'lon': (6, 11)},  # Switzerland
        'ZA': {'lat': (-47, -22), 'lon': (16, 33)},  # South Africa
        'EG': {'lat': (22, 32), 'lon': (25, 36)},  # Egypt
        'NG': {'lat': (4, 14), 'lon': (3, 15)},  # Nigeria
        'KE': {'lat': (-5, 5), 'lon': (34, 42)},  # Kenya
        'ET': {'lat': (3, 15), 'lon': (33, 48)},  # Ethiopia
        'MA': {'lat': (27, 36), 'lon': (-13, -1)},  # Morocco
    }
    
    # Fallback regions when country not in COUNTRY_BOUNDS
    REGIONS = {
        'UNKNOWN': {'lat': (-60, 85), 'lon': (-180, 180), 'countries': []},
    }
    
    # Map country codes to their coordinates region
    COUNTRY_TO_REGION = {k: k for k in COUNTRY_BOUNDS.keys()}  # Each country maps to itself
    
    def __init__(self, csv_path: Optional[str] = None):
        """
        Initialize GeoIP enricher.
        
        Args:
            csv_path: Optional path to IP2Location LITE DB5 CSV file.
                     If not provided, uses deterministic hash-based geolocation.
        """
        self.csv_path = csv_path or self._get_default_path()
        self.ip_ranges: list = []  # List of (ip_from, ip_to, country, latitude, longitude)
        
        if os.path.exists(self.csv_path):
            self._load_csv()
            logger.info("GeoIP CSV loaded successfully - using real data")
        else:
            logger.info(
                "GeoIP CSV not found - using deterministic hash-based coordinates. "
                "Map will show synthetic but consistent geolocation for all IPs."
            )
    
    @staticmethod
    def _get_default_path() -> str:
        """Get default path for IP2Location CSV in api1-collector/data/"""
        base_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        return os.path.join(base_dir, "data", "IP2LOCATION-LITE-DB5.CSV")
    
    def _load_csv(self):
        """Load IP ranges from CSV file."""
        try:
            with open(self.csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f, fieldnames=self.CSV_COLUMNS)
                for row in reader:
                    # Skip header if present
                    if row['ip_from'] == 'ip_from':
                        continue
                    
                    try:
                        ip_from = int(row['ip_from'])
                        ip_to = int(row['ip_to'])
                        country = row['country_name'].strip()
                        
                        # Parse latitude/longitude, handle empty strings
                        latitude = None
                        longitude = None
                        try:
                            lat_str = row['latitude'].strip()
                            lon_str = row['longitude'].strip()
                            if lat_str and lon_str:
                                latitude = float(lat_str)
                                longitude = float(lon_str)
                        except (ValueError, KeyError):
                            pass
                        
                        self.ip_ranges.append({
                            'ip_from': ip_from,
                            'ip_to': ip_to,
                            'country': country,
                            'latitude': latitude,
                            'longitude': longitude
                        })
                    except (ValueError, KeyError) as e:
                        logger.debug(f"Failed to parse CSV row: {e}")
                        continue
            
            logger.info(f"Loaded {len(self.ip_ranges)} IP ranges from {self.csv_path}")
        except Exception as e:
            logger.error(f"Failed to load GeoIP CSV: {e}")
    
    def lookup(self, ip: str) -> Tuple[Optional[str], Optional[float], Optional[float]]:
        """
        Look up geolocation for an IP address.
        
        Args:
            ip: IP address or CIDR range (e.g., '192.0.2.1' or '192.0.2.0/24')
            
        Returns:
            Tuple of (country, latitude, longitude) or (None, None, None) if not found.
        """
        # Extract single IP from CIDR if needed
        try:
            if '/' in ip:
                # CIDR range - use network address
                network = IPv4Network(ip, strict=False)
                ip_num = int(network.network_address)
            else:
                # Single IP
                ip_addr = IPv4Address(ip)
                ip_num = int(ip_addr)
        except Exception:
            logger.debug(f"Invalid IP address: {ip}")
            return None, None, None
        
        # Try to find in loaded CSV first
        if self.ip_ranges:
            for ip_range in self.ip_ranges:
                if ip_range['ip_from'] <= ip_num <= ip_range['ip_to']:
                    return (
                        ip_range['country'],
                        ip_range['latitude'],
                        ip_range['longitude']
                    )
        
        # Fallback: Generate synthetic coordinates based on IP hash
        # This ensures consistent, distributed coordinates without external data
        return self._generate_synthetic_coords(ip)
    
    def _generate_synthetic_coords(self, ip: str) -> Tuple[str, float, float]:
        """
        Generate deterministic synthetic coordinates for an IP using country-specific bounds.
        
        Uses country code from IP first octet to select precise geographic region.
        
        Args:
            ip: IP address
            
        Returns:
            Tuple of (country_code, latitude, longitude)
        """
        # Hash the IP to get consistent random values
        ip_hash = int(hashlib.md5(ip.encode()).hexdigest(), 16)
        
        # Extract first octet to infer country
        inferred_country = None
        try:
            if '/' in ip:
                network = IPv4Network(ip, strict=False)
                ip_str = str(network.network_address)
            else:
                ip_str = ip
            
            first_octet = int(ip_str.split('.')[0])
            
            # Look up country from simple first-octet table
            if 0 <= first_octet < len(self.IP_FIRST_OCTET_COUNTRY):
                inferred_country = self.IP_FIRST_OCTET_COUNTRY[first_octet]
        except:
            pass
        
        # Validate and use inferred country
        country_code = None
        bounds = None
        
        if inferred_country and inferred_country not in ['RESERVED', 'PRIVATE'] and inferred_country in self.COUNTRY_BOUNDS:
            country_code = inferred_country
            bounds = self.COUNTRY_BOUNDS[inferred_country]
        else:
            # Fallback: Use unknown bounds
            country_code = 'UNKNOWN'
            bounds = self.REGIONS['UNKNOWN']
        
        # Extract bounds and distribute coordinates within bounds
        lat_min, lat_max = bounds['lat']
        lon_min, lon_max = bounds['lon']
        
        # Use different parts of hash for lat/lon to get variance
        lat_ratio = (ip_hash // 256) % 10000 / 10000
        lon_ratio = (ip_hash // 65536) % 10000 / 10000
        
        latitude = lat_min + (lat_max - lat_min) * lat_ratio
        longitude = lon_min + (lon_max - lon_min) * lon_ratio
        
        return country_code, latitude, longitude
    
    def enrich_threat(self, threat) -> None:
        """
        Enrich a ThreatIP object with geolocation data.
        
        Args:
            threat: ThreatIP object to enrich (modified in place).
        """
        country, latitude, longitude = self.lookup(threat.ip)
        threat.country = country
        threat.latitude = latitude
        threat.longitude = longitude
