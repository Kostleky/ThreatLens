from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy import update
from datetime import datetime
from typing import List, Optional

from src.models.threat_feed import ThreatFeed
from src.services.threat_feed_interface import ThreatIP


class ThreatFeedRepository:
    """Repository for threat feed persistence with incremental update logic."""

    def __init__(self, db: Session):
        self.db = db

    def insert_feed(self, ip_data: dict, score: int) -> bool:
        """Legacy method for backward compatibility."""
        try:
            self.db.add(
                ThreatFeed(
                    ip=ip_data.get("ip"),
                    confidence=score,
                    country=ip_data.get("country", "Unknown"),
                    source=ip_data.get("source", "unknown"),
                )
            )
            self.db.flush()
            return True
        except IntegrityError:
            self.db.rollback()
            return False

    def insert_or_update_feed(self, threat: ThreatIP) -> tuple[bool, str]:
        """
        Insert or update a threat IP in the database.
        
        If the IP exists, updates all fields with new data.
        If the IP doesn't exist, creates a new record.
        
        Args:
            threat: ThreatIP object with threat data.
            
        Returns:
            Tuple of (success: bool, action: str) where action is 'inserted' or 'updated'.
        """
        try:
            # Check if IP already exists
            existing = self.db.query(ThreatFeed).filter(ThreatFeed.ip == threat.ip).first()
            
            if existing:
                # Update existing record
                existing.confidence = threat.confidence
                existing.country = threat.country
                existing.source = threat.source
                existing.latitude = threat.latitude
                existing.longitude = threat.longitude
                # Set flag: True only if we have real enriched coordinates
                existing.has_real_coordinates = bool(threat.latitude and threat.longitude)
                existing.attack_types = [t.value for t in threat.attack_types]
                existing.port = threat.port
                existing.sbl_id = threat.sbl_id
                existing.num_reports = threat.num_reports
                existing.num_attacks = threat.num_attacks
                existing.threat_metadata = threat.metadata
                existing.last_seen = threat.last_seen or datetime.utcnow()
                existing.last_updated = datetime.utcnow()
                
                self.db.flush()
                return True, "updated"
            else:
                # Insert new record
                new_threat = ThreatFeed(
                    ip=threat.ip,
                    confidence=threat.confidence,
                    country=threat.country,
                    source=threat.source,
                    latitude=threat.latitude,
                    longitude=threat.longitude,
                    has_real_coordinates=bool(threat.latitude and threat.longitude),
                    attack_types=[t.value for t in threat.attack_types],
                    port=threat.port,
                    sbl_id=threat.sbl_id,
                    num_reports=threat.num_reports,
                    num_attacks=threat.num_attacks,
                    threat_metadata=threat.metadata,
                    created_at=threat.created_at,
                    last_seen=threat.last_seen or datetime.utcnow(),
                    last_updated=datetime.utcnow()
                )
                self.db.add(new_threat)
                self.db.flush()
                return True, "inserted"
        except IntegrityError as e:
            self.db.rollback()
            return False, f"integrity_error: {str(e)}"
        except Exception as e:
            self.db.rollback()
            return False, f"error: {str(e)}"

    def batch_insert_or_update(self, threats: List[ThreatIP]) -> dict:
        """
        Batch insert or update multiple threats.
        
        Args:
            threats: List of ThreatIP objects.
            
        Returns:
            Dictionary with counts: {inserted: int, updated: int, failed: int, total: int}
        """
        stats = {"inserted": 0, "updated": 0, "failed": 0, "total": len(threats)}
        
        for threat in threats:
            success, action = self.insert_or_update_feed(threat)
            if success:
                if action == "inserted":
                    stats["inserted"] += 1
                elif action == "updated":
                    stats["updated"] += 1
            else:
                stats["failed"] += 1
        
        try:
            self.db.commit()
        except Exception as e:
            self.db.rollback()
            stats["failed"] = len(threats)
            stats["inserted"] = 0
            stats["updated"] = 0
        
        return stats

    def get_live(self, limit: int = 100) -> list[ThreatFeed]:
        return self.db.query(ThreatFeed).order_by(ThreatFeed.id.desc()).limit(limit).all()

    def get_top10(self) -> list[ThreatFeed]:
        return self.db.query(ThreatFeed).order_by(ThreatFeed.confidence.desc()).limit(10).all()
    
    def count_all(self) -> int:
        """Get total count of threat IPs in database."""
        return self.db.query(ThreatFeed).count()
