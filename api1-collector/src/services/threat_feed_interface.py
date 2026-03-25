"""
Interface and data models for threat feed sources.
Defines the standard contract for all threat feed providers.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional
from enum import Enum


class AttackType(str, Enum):
    """Types of attacks associated with threat IPs."""
    C2 = "C2"  # Command & Control
    BOTNET = "botnet"
    MALWARE = "malware"
    PHISHING = "phishing"
    SPAM = "spam"
    DDoS = "ddos"
    SCANNER = "scanner"
    EXPLOIT = "exploit"
    WORM = "worm"
    TROJAN = "trojan"
    RANSOMWARE = "ransomware"
    BRUTE_FORCE = "brute_force"
    SSH_ATTACK = "ssh_attack"
    UNKNOWN = "unknown"


@dataclass
class ThreatIP:
    """
    Unified representation of a threat IP.
    
    Each threat IP can come from multiple sources, so confidence and metadata
    may vary. When aggregating from multiple sources, confidence is averaged
    and attack types are merged.
    """
    # Core fields
    ip: str  # IP address or CIDR range
    source: str  # Source name (e.g., 'Spamhaus DROP', 'DShield', 'CINS Army', 'AbuseIPDB')
    confidence: float  # 0-100, real value from source (never hardcoded)
    
    # Geolocation (enriched offline)
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    country: Optional[str] = None
    
    # Threat metadata
    attack_types: List[AttackType] = field(default_factory=lambda: [AttackType.UNKNOWN])
    port: Optional[int] = None  # Associated port if known
    
    # Source-specific metadata
    sbl_id: Optional[str] = None  # Spamhaus SBL ID (e.g., 'SBL123456')
    num_reports: Optional[int] = None  # Number of reports (e.g., from AbuseIPDB)
    num_attacks: Optional[int] = None  # Number of attacks recorded (e.g., from DShield)
    
    # Timestamps
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_seen: Optional[datetime] = None
    
    # Flexible metadata for future extensions
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __hash__(self):
        """Hash based on IP for deduplication."""
        return hash(self.ip)
    
    def __eq__(self, other):
        """Equality based on IP for deduplication."""
        if not isinstance(other, ThreatIP):
            return False
        return self.ip == other.ip


class ThreatFeedSource(ABC):
    """
    Abstract base class for all threat feed sources.
    
    Implementing sources must:
    1. Fetch threat data from their respective endpoints
    2. Parse and normalize data into ThreatIP objects
    3. Extract REAL confidence values (never hardcoded)
    4. Supply reasonable attack types
    """
    
    def __init__(self):
        self.name: str = ""  # Must be set by subclass
    
    @abstractmethod
    def fetch(self) -> List[ThreatIP]:
        """
        Fetch and parse threat data from source.
        
        Returns:
            List of ThreatIP objects with normalized data.
            
        Raises:
            Exception: If fetch fails irrecoverably.
        """
        pass


class ThreatFeedAggregator:
    """
    Aggregates threat data from multiple sources.
    
    Handles:
    - Fetching from all sources in parallel where possible
    - Deduplicating by IP address
    - Averaging confidence when same IP appears in multiple sources
    - Merging attack types from different sources
    - Error handling (if one source fails, others continue)
    """
    
    def __init__(self, sources: List[ThreatFeedSource]):
        """
        Initialize aggregator with threat feed sources.
        
        Args:
            sources: List of ThreatFeedSource instances to aggregate from.
        """
        self.sources = sources
    
    def aggregate(self) -> List[ThreatIP]:
        """
        Fetch and aggregate threat data from all sources.
        
        Returns:
            List of deduplicated ThreatIP objects.
            When same IP appears in multiple sources:
            - Confidence is averaged
            - Attack types are merged
            - Source is set to combined string
        """
        all_threats: Dict[str, List[ThreatIP]] = {}  # IP -> list of ThreatIP objects
        
        # Fetch from all sources
        for source in self.sources:
            try:
                threats = source.fetch()
                for threat in threats:
                    if threat.ip not in all_threats:
                        all_threats[threat.ip] = []
                    all_threats[threat.ip].append(threat)
            except Exception as e:
                print(f"Warning: Failed to fetch from {source.name}: {e}")
                # Continue with other sources
        
        # Deduplicate and merge
        deduplicated: List[ThreatIP] = []
        for ip, threat_list in all_threats.items():
            if len(threat_list) == 1:
                deduplicated.append(threat_list[0])
            else:
                # Merge multiple threat reports for same IP
                merged = self._merge_threats(threat_list)
                deduplicated.append(merged)
        
        return deduplicated
    
    @staticmethod
    def _merge_threats(threats: List[ThreatIP]) -> ThreatIP:
        """
        Merge multiple ThreatIP objects for the same IP.
        
        Args:
            threats: List of ThreatIP objects with identical IP.
            
        Returns:
            Merged ThreatIP with averaged confidence and merged metadata.
        """
        # Use first threat as base
        merged = threats[0]
        
        # Average confidence from all sources
        avg_confidence = sum(t.confidence for t in threats) / len(threats)
        merged.confidence = avg_confidence
        
        # Combine source names
        source_names = [t.source for t in threats]
        merged.source = " + ".join(source_names)
        
        # Merge attack types
        all_attack_types = set()
        for threat in threats:
            all_attack_types.update(threat.attack_types)
        merged.attack_types = list(all_attack_types)
        
        # Collect metadata from all sources
        for threat in threats[1:]:
            if threat.sbl_id and not merged.sbl_id:
                merged.sbl_id = threat.sbl_id
            if threat.num_reports and not merged.num_reports:
                merged.num_reports = threat.num_reports
            if threat.num_attacks and not merged.num_attacks:
                merged.num_attacks = threat.num_attacks
            if threat.port and not merged.port:
                merged.port = threat.port
            # Merge additional metadata
            merged.metadata.update(threat.metadata)
        
        return merged
