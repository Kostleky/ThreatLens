"""
Real IP geolocation enrichment using ip-api.com/batch API.

Enriches high-risk IPs (confidence >= 90) with real geographic coordinates.
For low-risk IPs, coordinates remain NULL to optimize API usage.

API: http://ip-api.com/batch (POST)
Rate Limit: 45 HTTP requests/minute (free tier)
Batch Size: Max 100 IPs per request
Response: JSON array with lat, lon, city, country, isp fields
"""

import requests
import time
import logging
from typing import List, Dict, Optional, Tuple
from datetime import datetime, timedelta
import ipaddress

logger = logging.getLogger(__name__)


class RealIPGeoEnricher:
    """
    Enriches high-risk IP addresses with real geographic coordinates from ip-api.com/batch API.
    
    Handles:
    - Batch processing (100 IPs per request)
    - Rate limiting (45 calls/minute)
    - Error handling with graceful degradation
    - Private IP filtering (ip-api.com rejects these)
    - Retry logic for transient failures
    """
    
    API_URL = "http://ip-api.com/batch"
    BATCH_SIZE = 100
    RATE_LIMIT_CALLS_PER_MIN = 45
    RATE_LIMIT_DELAY = 60.0 / RATE_LIMIT_CALLS_PER_MIN  # ~1.33 seconds
    REQUEST_TIMEOUT = 30  # seconds
    MAX_RETRIES = 3
    
    # Private IP ranges to filter out (ip-api.com rejects these)
    PRIVATE_IP_PREFIXES = (
        '10.',
        '172.16.', '172.17.', '172.18.', '172.19.',
        '172.20.', '172.21.', '172.22.', '172.23.',
        '172.24.', '172.25.', '172.26.', '172.27.',
        '172.28.', '172.29.', '172.30.', '172.31.',
        '192.168.',
        '127.',
        '169.254.',
    )
    
    def __init__(self):
        """Initialize the enricher with rate limit tracking."""
        self.last_api_call = None
        self.api_failures = 0
        self.api_successes = 0
    
    def _extract_ip_from_cidr(self, ip_str: str) -> Optional[str]:
        """
        Extract a single IP address from CIDR notation.
        
        Examples:
        - "192.168.1.1" → "192.168.1.1" (already an IP, return as-is)
        - "192.168.1.0/24" → "192.168.1.0" (network address)
        
        Args:
            ip_str: IP address or CIDR notation string
            
        Returns:
            Single IP address string or None if invalid
        """
        try:
            if '/' in ip_str:
                # Parse as CIDR network and get network address
                network = ipaddress.ip_network(ip_str, strict=False)
                return str(network.network_address)
            else:
                # Validate it's a valid IP (not wildcard or reserved)
                ip_obj = ipaddress.ip_address(ip_str)
                return str(ip_obj)
        except (ValueError, TypeError) as e:
            logger.debug(f"Invalid IP/CIDR '{ip_str}': {e}")
            return None
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private ranges (ip-api.com will reject these)."""
        return any(ip.startswith(prefix) for prefix in self.PRIVATE_IP_PREFIXES)
    
    def _wait_for_rate_limit(self) -> None:
        """Respect rate limit: max 45 calls per minute."""
        if self.last_api_call is None:
            return
        
        elapsed = time.time() - self.last_api_call
        if elapsed < self.RATE_LIMIT_DELAY:
            wait_time = self.RATE_LIMIT_DELAY - elapsed
            logger.debug(f"Rate limiting: waiting {wait_time:.2f}s before next API call")
            time.sleep(wait_time)
    
    def _call_api(self, batch_data: List[Dict]) -> Dict[str, Optional[Tuple[float, float]]]:
        """
        Call ip-api.com/batch API with a batch of IPs.
        
        Request format: [{"query": "1.2.3.4"}, {"query": "5.6.7.8"}, ...]
        Response format: [{"status": "success", "lat": 37.4, "lon": -122.1}, ...]
        
        Args:
            batch_data: List of {"query": ip} dicts
            
        Returns:
            Dict[ip] -> (lat, lon) tuple or None if failed
        """
        results = {}
        retries = 0
        
        while retries < self.MAX_RETRIES:
            try:
                self._wait_for_rate_limit()
                
                logger.debug(f"Calling ip-api.com/batch with {len(batch_data)} IPs (attempt {retries + 1})")
                
                response = requests.post(
                    self.API_URL,
                    json=batch_data,
                    timeout=self.REQUEST_TIMEOUT,
                    headers={'Content-Type': 'application/json'}
                )
                
                self.last_api_call = time.time()
                response.raise_for_status()
                
                data = response.json()
                if not isinstance(data, list):
                    logger.error(f"Unexpected API response format: {type(data)}")
                    self.api_failures += 1
                    return {}
                
                # Process each IP result
                for item in data:
                    status = item.get('status')
                    ip = item.get('query')
                    
                    if not ip:
                        logger.warning("API response missing 'query' field")
                        continue
                    
                    if status == 'success':
                        lat = item.get('lat')
                        lon = item.get('lon')
                        if lat is not None and lon is not None:
                            results[ip] = (lat, lon)
                            logger.debug(f"Enriched {ip}: ({lat}, {lon})")
                        else:
                            logger.warning(f"API response for {ip} missing lat/lon: {item}")
                            results[ip] = None
                    else:
                        # status='fail' or other - API rejected this IP
                        reason = item.get('message', 'unknown')
                        logger.debug(f"API skipped {ip}: {reason}")
                        results[ip] = None
                
                self.api_successes += 1
                logger.info(f"Successfully enriched {len([r for r in results.values() if r])} IPs from batch")
                return results
            
            except requests.exceptions.Timeout:
                retries += 1
                logger.warning(f"API timeout on attempt {retries}/{self.MAX_RETRIES}, retrying...")
                if retries >= self.MAX_RETRIES:
                    logger.error(f"API timeout after {self.MAX_RETRIES} attempts")
                    self.api_failures += 1
                    return {}
                time.sleep(2 ** retries)  # Exponential backoff
            
            except requests.exceptions.ConnectionError as e:
                retries += 1
                logger.warning(f"API connection error on attempt {retries}/{self.MAX_RETRIES}: {e}")
                if retries >= self.MAX_RETRIES:
                    logger.error(f"API unreachable after {self.MAX_RETRIES} attempts: {e}")
                    self.api_failures += 1
                    return {}
                time.sleep(2 ** retries)
            
            except requests.exceptions.HTTPError as e:
                if response.status_code == 429:
                    # Rate limited by API
                    logger.warning("API rate limit hit (429), backing off...")
                    time.sleep(60)  # Wait 1 minute before retry
                    retries += 1
                else:
                    logger.error(f"API HTTP error: {response.status_code} - {e}")
                    self.api_failures += 1
                    return {}
            
            except Exception as e:
                logger.error(f"Unexpected API error: {e}", exc_info=True)
                self.api_failures += 1
                return {}
        
        return {}
    
    def enrich_batch(self, threats: List) -> Dict[str, Optional[Tuple[float, float]]]:
        """
        Enrich a batch of high-risk threats with real coordinates.
        
        Handles CIDR notation by extracting network addresses.
        Filters out private IPs before sending to API.
        
        Args:
            threats: List of ThreatFeed objects with ip, confidence fields
            
        Returns:
            Dict mapping IP strings to (lat, lon) tuples or None
        """
        if not threats:
            logger.debug("No threats to enrich")
            return {}
        
        logger.info(f"Starting enrichment for {len(threats)} high-risk threats")
        
        # Convert IP/CIDR to individual IP addresses
        ip_map = {}  # Maps threat.ip → extracted IP for API call
        valid_threats = []
        
        for threat in threats:
            extracted_ip = self._extract_ip_from_cidr(threat.ip)
            if not extracted_ip:
                logger.warning(f"Skipping invalid IP/CIDR: {threat.ip}")
                continue
            
            if self._is_private_ip(extracted_ip):
                logger.debug(f"Skipping private IP: {extracted_ip}")
                continue
            
            ip_map[extracted_ip] = threat.ip  # Map back to original
            valid_threats.append((threat, extracted_ip))
        
        logger.info(f"Converted {len(valid_threats)} threats to public IPs (filtered {len(threats) - len(valid_threats)})")
        
        if not valid_threats:
            logger.info("No valid public IPs to enrich after filtering")
            return {}
        
        # Process in batches of 100
        all_results = {}
        for i in range(0, len(valid_threats), self.BATCH_SIZE):
            batch = valid_threats[i:i + self.BATCH_SIZE]
            batch_data = [{"query": ip} for _, ip in batch]
            
            logger.info(f"Processing batch {i//self.BATCH_SIZE + 1}: {len(batch_data)} IPs")
            
            batch_results = self._call_api(batch_data)
            
            # Map results back to original IP/CIDR notation
            for extracted_ip, coords in batch_results.items():
                original_ip = ip_map.get(extracted_ip, extracted_ip)
                all_results[original_ip] = coords
        
        enriched = len([r for r in all_results.values() if r])
        logger.info(f"Enrichment complete: {enriched}/{len(threats)} IPs with real coords")
        return all_results
    
    def apply_enrichment(self, threat, real_coords: Dict) -> None:
        """
        Apply real coordinates to a threat object.
        
        If coordinates not found in real_coords dict, leaves threat unchanged.
        This allows graceful degradation: threats stay NULL if enrichment failed.
        
        Args:
            threat: ThreatFeed object to update
            real_coords: Dict[ip] -> (lat, lon) from enrich_batch()
        """
        if threat.ip not in real_coords:
            logger.debug(f"{threat.ip} not in enrichment results, skipping")
            return
        
        coords = real_coords[threat.ip]
        if coords is None:
            logger.debug(f"{threat.ip} enrichment returned None (private/rejected IP)")
            return
        
        lat, lon = coords
        threat.latitude = lat
        threat.longitude = lon
        logger.debug(f"Applied real coords to {threat.ip}: ({lat}, {lon})")
    
    def get_stats(self) -> Dict:
        """Return enrichment statistics."""
        return {
            "api_successes": self.api_successes,
            "api_failures": self.api_failures,
            "rate_limit_delay": self.RATE_LIMIT_DELAY,
            "batch_size": self.BATCH_SIZE
        }
