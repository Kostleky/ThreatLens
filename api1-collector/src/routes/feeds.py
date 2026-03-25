from datetime import datetime, timedelta
import os
import time
import logging
import json
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, String

from src.models.session import get_db
from src.models.threat_feed import ThreatFeed
from src.repositories.threat_feed_repository import ThreatFeedRepository
from src.services.threat_feed_interface import ThreatFeedAggregator
from src.services.threat_feeds import (
    SpamhausDROP,
    DShield,
    BlocklistDe,
    AbuseIPDB
)
from src.services.real_geoip_enricher import RealIPGeoEnricher

logger = logging.getLogger(__name__)
router = APIRouter()


def normalize_coords(lat, lon):
    """
    Ensure latitude and longitude are in valid ranges. Swap if swapped.
    
    Valid ranges: latitude [-90, 90], longitude [-180, 180]
    If values outside these ranges, attempts to swap them to correct positions.
    
    Args:
        lat: Latitude value (or possibly longitude if swapped)
        lon: Longitude value (or possibly latitude if swapped)
        
    Returns:
        Tuple of (corrected_lat, corrected_lon)
    """
    if lat is None or lon is None:
        return lat, lon
    
    # If abs(lat) > 90, then lat is out of valid range for latitude
    # This suggests it might be longitude that was mistakenly assigned as latitude
    if abs(lat) > 90 and abs(lon) <= 90:
        # They're swapped - return them in correct order
        return lon, lat
    
    return lat, lon


def _refresh_feeds_with_error_handling(db: Session):
    """
    Refresh threat feeds from all sources with robust error handling.
    
    Never raises exceptions - logs errors and continues.
    Returns dict with stats even if partial failure.
    """
    start_time = time.time()
    repo = ThreatFeedRepository(db)
    enricher = RealIPGeoEnricher()
    
    stats = {
        "status": "success",
        "fetched": 0,
        "enriched": 0,
        "inserted": 0,
        "updated": 0,
        "failed": 0,
        "errors": []
    }
    
    # Initialize threat feed sources
    abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")
    sources = [
        SpamhausDROP(use_extended=False),
        DShield(),
        BlocklistDe(),
    ]
    
    if abuseipdb_key and abuseipdb_key.strip():
        sources.append(AbuseIPDB(abuseipdb_key))
    
    # Fetch and aggregate from all sources
    try:
        logger.info("Starting feed refresh from %d sources...", len(sources))
        aggregator = ThreatFeedAggregator(sources)
        threats = aggregator.aggregate()
        stats["fetched"] = len(threats)
        logger.info("Fetched %d threats from all sources", stats["fetched"])
    except Exception as e:
        logger.error(f"Aggregation failed: {str(e)}", exc_info=True)
        stats["errors"].append(f"Aggregation failed: {str(e)}")
        threats = []  # Continue with empty list
    
    if threats:
        # Separate threats by risk level
        high_risk = [t for t in threats if t.confidence >= 90]
        low_risk = [t for t in threats if t.confidence < 90]
        logger.info("Separated: %d high-risk, %d low-risk threats", len(high_risk), len(low_risk))
        
        # Enrich high-risk IPs with real coordinates from API
        if high_risk:
            try:
                real_coords = enricher.enrich_batch(high_risk)
                for threat in high_risk:
                    try:
                        enricher.apply_enrichment(threat, real_coords)
                        if threat.latitude and threat.longitude:
                            stats["enriched"] += 1
                    except Exception as e:
                        logger.warning(f"Enrichment failed for {threat.ip}: {str(e)}")
                        stats["errors"].append(f"Enrich {threat.ip}: {str(e)}")
            except Exception as e:
                logger.warning(f"Batch geo-enrichment failed: {str(e)}")
                stats["errors"].append(f"Batch enrichment: {str(e)}")
        
        # Explicitly NULL-out low-risk coordinates for consistency
        for threat in low_risk:
            threat.latitude = None
            threat.longitude = None
        
        logger.info("Enriched %d/%d high-risk threats with real geolocation", stats["enriched"], len(high_risk))
        
        # Insert or update in database
        try:
            logger.info("Inserting/updating threats in database...")
            db_stats = repo.batch_insert_or_update(threats)
            stats["inserted"] = db_stats.get("inserted", 0)
            stats["updated"] = db_stats.get("updated", 0)
            stats["failed"] = db_stats.get("failed", 0)
        except Exception as e:
            logger.error(f"Database save failed: {str(e)}", exc_info=True)
            stats["errors"].append(f"DB save: {str(e)}")
            stats["failed"] = len(threats)
    
    # Determine overall status
    if not stats["errors"]:
        stats["status"] = "success"
    elif stats["fetched"] > 0:
        stats["status"] = "partial"
    else:
        stats["status"] = "failed"
    
    duration = time.time() - start_time
    stats["duration_seconds"] = round(duration, 2)
    
    logger.info(
        f"Feed refresh completed: status={stats['status']}, inserted={stats['inserted']}, "
        f"updated={stats['updated']}, failed={stats['failed']}, duration={stats['duration_seconds']}s"
    )
    
    return stats


@router.post("/refresh")
def refresh_feeds(db: Session = Depends(get_db)):
    """
    Refresh threat feeds from all sources.
    
    Fetches data from:
    1. Spamhaus DROP - CIDR ranges (1500+ entries)
    2. DShield/ISC - Per-IP threat list (1500+ entries)
    3. AbuseIPDB - Blacklist with confidence scores (if API key configured)
    
    Aggregates, deduplicates, enriches with GeoIP, and stores in database.
    
    Returns:
        {
            "status": "success|partial|failed",
            "duration_seconds": float,
            "fetched": int,
            "enriched": int,
            "inserted": int,
            "updated": int,
            "failed": int,
            "errors": [error_messages]
        }
    """
    return _refresh_feeds_with_error_handling(db)



@router.get("/live")
def get_live_feeds(
    page: int = 1,
    limit: int = 50,
    attack_type: Optional[str] = None,
    min_score: float = 0,
    ip_search: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Get live threat feeds with pagination and filtering.
    
    Query params:
    - page: Page number (1-indexed), default 1
    - limit: Items per page, default 50, max 5000
    - attack_type: Filter by attack type (e.g., SSH_ATTACK, DDOS)
    - min_score: Minimum confidence score (0-100)
    - ip_search: Search IP by substring (e.g., 192.168)
    """
    from sqlalchemy import or_, and_
    
    limit = min(limit, 5000)  # Cap at max 5000
    offset = (page - 1) * limit
    
    # Build query with filters
    query = db.query(ThreatFeed)
    
    # Filter by confidence score
    if min_score > 0:
        query = query.filter(ThreatFeed.confidence >= min_score)
    
    # Filter by attack type (JSON array contains)
    if attack_type:
        query = query.filter(func.cast(ThreatFeed.attack_types, String).ilike(f'%{attack_type}%'))
    
    # Search by IP substring
    if ip_search:
        query = query.filter(ThreatFeed.ip.contains(ip_search))
    
    # Get total count for pagination
    total_count = query.count()
    
    # Apply ordering, pagination
    feeds = query.order_by(ThreatFeed.id.desc()).offset(offset).limit(limit).all()
    
    return {
        "status": "success",
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total_count,
            "total_pages": (total_count + limit - 1) // limit
        },
        "data": [
            (lambda lat, lon: {
                "ip": f.ip,
                "confidence": f.confidence,
                "country": f.country,
                "source": f.source,
                "attack_types": f.attack_types or [],
                "latitude": lat,
                "longitude": lon,
                "has_real_coordinates": f.has_real_coordinates,
                "reports": f.num_reports or 0,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None
            })(*normalize_coords(f.latitude, f.longitude))
            for f in feeds
        ]
    }


@router.get("/top10")
def get_top10(db: Session = Depends(get_db)):
    repo = ThreatFeedRepository(db)
    feeds = repo.get_top10()

    return {
        "status": "success",
        "data": [
            (lambda lat, lon: {
                "ip": f.ip,
                "confidence": f.confidence,
                "country": f.country,
                "source": f.source,
                "attack_types": f.attack_types or [],
                "latitude": lat,
                "longitude": lon,
                "has_real_coordinates": f.has_real_coordinates
            })(*normalize_coords(f.latitude, f.longitude))
            for f in feeds
        ]
    }


@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    """Get dashboard statistics"""
    repo = ThreatFeedRepository(db)
    
    total_threats = db.query(func.count(ThreatFeed.id)).scalar() or 0
    high_severity = db.query(func.count(ThreatFeed.id)).filter(ThreatFeed.confidence >= 90).scalar() or 0
    num_sources = db.query(func.count(func.distinct(ThreatFeed.source))).scalar() or 0
    
    return {
        "status": "success",
        "data": {
            "total_threats": total_threats,
            "high_severity": high_severity,
            "active_sources": num_sources
        }
    }


@router.get("/sources")
def get_sources(db: Session = Depends(get_db)):
    """Get list of active threat sources and their counts"""
    rows = (
        db.query(ThreatFeed.source, func.count(ThreatFeed.id).label("count"))
        .group_by(ThreatFeed.source)
        .order_by(func.count(ThreatFeed.id).desc())
        .all()
    )
    
    return {
        "status": "success",
        "data": [
            {"name": source, "count": count}
            for source, count in rows
        ]
    }

@router.get("/timeline")
def get_timeline(days: int = 7, db: Session = Depends(get_db)):
    """
    Get temporal attack data grouped by attack type for the timeline chart.
    Returns attack counts per day per attack type.
    """
    days = 30 if days >= 30 else 7
    start_date = datetime.utcnow() - timedelta(days=days - 1)

    # Query threat feeds from date range
    rows = (
        db.query(
            func.date(ThreatFeed.created_at).label("day"),
            ThreatFeed.attack_types,
        )
        .filter(ThreatFeed.created_at >= start_date)
        .all()
    )

    labels = [
        (start_date + timedelta(days=i)).date().isoformat()
        for i in range(days)
    ]

    # Initialize series by attack type
    attack_types_set = set()
    day_counts = {label: {} for label in labels}
    label_to_index = {label: idx for idx, label in enumerate(labels)}

    # Process rows and count by attack type per day
    for day, attack_types_json in rows:
        day_label = day.isoformat() if hasattr(day, "isoformat") else str(day)
        if day_label not in day_counts:
            day_counts[day_label] = {}
        
        # Handle attack_types - could be JSON string or Python list or NULL
        if attack_types_json:
            # Parse if it's a JSON string (not yet deserialized by SQLAlchemy)
            if isinstance(attack_types_json, str):
                try:
                    attack_types_list = json.loads(attack_types_json)
                except (json.JSONDecodeError, TypeError):
                    attack_types_list = []
            else:
                # Already a list (SQLAlchemy deserialized it)
                attack_types_list = attack_types_json if isinstance(attack_types_json, list) else []
            
            # Count each attack type
            for attack_type in attack_types_list:
                if attack_type:  # Skip empty strings
                    attack_types_set.add(attack_type)
                    if attack_type not in day_counts[day_label]:
                        day_counts[day_label][attack_type] = 0
                    day_counts[day_label][attack_type] += 1

    # Build final series with all days (including empty ones)
    series = {atype: [0] * days for atype in sorted(attack_types_set)}
    
    for day_label, counts in day_counts.items():
        idx = label_to_index.get(day_label)
        if idx is not None:
            for atype, count in counts.items():
                if atype in series:
                    series[atype][idx] = count

    return {"status": "success", "labels": labels, "series": series}


@router.get("/check/{ip}")
def check_single_ip(ip: str):
    """
    Check details for a single IP address using AbuseIPDB /check endpoint.
    
    Returns full details from AbuseIPDB API including:
    - abuseConfidenceScore (0-100)
    - totalReports
    - lastReportedAt
    - usageType, ISP, domain, hostnames, etc.
    """
    try:
        abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")
        if not abuseipdb_key:
            return {"error": "AbuseIPDB API key not configured", "ip": ip}
        
        abuse_checker = AbuseIPDB(abuseipdb_key)
        result = abuse_checker.check_single_ip(ip)
        return result
    
    except Exception as e:
        logger.error(f"Error checking IP {ip}: {e}")
        return {"error": str(e), "ip": ip}


@router.get("/health")
def health():
    return {"status": "ok"}