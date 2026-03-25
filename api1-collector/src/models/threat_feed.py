from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, Text, Boolean
from datetime import datetime
from src.models.database import Base

class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, unique=True, index=True)
    confidence = Column(Float)  # Changed from Integer to Float for precision
    country = Column(String)
    source = Column(String, default="unknown")
    
    # Geolocation
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    has_real_coordinates = Column(Boolean, default=False, index=True)  # True if enriched with real geo API
    
    # Threat metadata
    attack_types = Column(JSON, nullable=True)  # List of attack types
    port = Column(Integer, nullable=True)
    
    # Source-specific metadata
    sbl_id = Column(String, nullable=True)  # Spamhaus SBL ID
    num_reports = Column(Integer, nullable=True)  # Number of reports (AbuseIPDB)
    num_attacks = Column(Integer, nullable=True)  # Number of attacks (DShield)
    
    # Flexible metadata for future extensions (renamed to avoid SQLAlchemy reserved name)
    threat_metadata = Column(JSON, nullable=True)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    last_seen = Column(DateTime, nullable=True)
    last_updated = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)