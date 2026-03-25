from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import os
import time
import logging
from apscheduler.schedulers.background import BackgroundScheduler
from pytz import utc

from src.models.database import SessionLocal, init_db
from src.models.threat_feed import ThreatFeed
from src.routes import feeds
from src.repositories.threat_feed_repository import ThreatFeedRepository
from src.services.threat_feed_interface import ThreatFeedAggregator
from src.services.threat_feeds import SpamhausDROP, DShield, BlocklistDe, AbuseIPDB
from src.services.real_geoip_enricher import RealIPGeoEnricher

logger = logging.getLogger(__name__)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)

def populate_initial_feeds():
    """Populate database with initial threat feed data."""
    try:
        db = SessionLocal()
        
        # Check if database already has data
        existing_count = db.query(ThreatFeed).count()
        
        if existing_count > 0:
            logger.info(f"Database already contains {existing_count} threat entries, skipping initial load")
            db.close()
            return
        
        logger.info("Starting initial threat feed population...")
        start = time.time()
        
        repo = ThreatFeedRepository(db)
        enricher = RealIPGeoEnricher()
        
        abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")
        sources = [
            SpamhausDROP(use_extended=False),
            DShield(),
            BlocklistDe(),
        ]
        if abuseipdb_key and abuseipdb_key.strip():
            sources.append(AbuseIPDB(abuseipdb_key))
        
        aggregator = ThreatFeedAggregator(sources)
        threats = aggregator.aggregate()
        logger.info(f"Fetched {len(threats)} threats from sources")
        
        # Separate threats by risk level
        high_risk = [t for t in threats if t.confidence >= 90]
        low_risk = [t for t in threats if t.confidence < 90]
        logger.info(f"Separated: {len(high_risk)} high-risk, {len(low_risk)} low-risk threats")
        
        # Enrich high-risk IPs with real coordinates from API
        enriched = 0
        if high_risk:
            try:
                real_coords = enricher.enrich_batch(high_risk)
                for threat in high_risk:
                    enricher.apply_enrichment(threat, real_coords)
                    if threat.latitude and threat.longitude:
                        enriched += 1
            except Exception as e:
                logger.error(f"Real geolocation enrichment failed: {e}", exc_info=True)
        
        # Explicitly NULL-out low-risk coordinates for consistency
        for threat in low_risk:
            threat.latitude = None
            threat.longitude = None
        
        logger.info(f"Enriched {enriched}/{len(high_risk)} high-risk threats with real geolocation")
        
        stats = repo.batch_insert_or_update(threats)
        duration = time.time() - start
        
        logger.info(
            f"Initial feed population completed in {duration:.2f}s: "
            f"inserted={stats['inserted']}, updated={stats['updated']}, failed={stats['failed']}"
        )
    except Exception as e:
        logger.error(f"Failed to populate initial feeds: {e}", exc_info=True)
    finally:
        try:
            db.close()
        except:
            pass

# Startup event to initialize DB
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize DB and populate with initial data
    init_db()
    logger.info("✓ Database initialized")
    populate_initial_feeds()
    logger.info("✓ Initial feeds loaded")
    
    # Start APScheduler for background jobs
    scheduler = BackgroundScheduler(timezone=utc)
    
    # Job 1: Refresh feeds every 5 minutes
    def _refresh_job():
        """Background job to refresh threat feeds every 5 minutes."""
        db = SessionLocal()
        try:
            from src.routes.feeds import _refresh_feeds_with_error_handling
            stats = _refresh_feeds_with_error_handling(db)
            if stats["errors"]:
                logger.warning(f"Refresh cycle had {len(stats['errors'])} error(s): {stats['errors']}")
        except Exception as e:
            logger.error(f"Refresh job crashed: {e}", exc_info=True)
        finally:
            db.close()
    
    scheduler.add_job(_refresh_job, "interval", minutes=5, id="refresh_feeds",
                      coalesce=True, max_instances=1, name="Threat Feed Refresh")
    
    # Job 2: Geo-enrichment worker with smart pause/resume
    def _geo_enrich_job():
        """
        Background job to enrich IPs with real coordinates, with adaptive interval.
        Processes multiple batches within rate limit (45 calls/min).
        """
        db = SessionLocal()
        total_enriched = 0
        total_failed = 0
        
        try:
            # Step 1: Quick count check
            false_count = db.query(ThreatFeed).filter(
                ThreatFeed.has_real_coordinates == False
            ).count()
            
            current_job = scheduler.get_job("geo_enrich")
            
            if false_count == 0:
                # All IPs enriched → switch to pause mode (10 min check only)
                if current_job:
                    # Check if current interval is not already 10 min
                    try:
                        if current_job.trigger.interval.total_seconds() != 600:
                            scheduler.reschedule_job("geo_enrich", trigger="interval", minutes=10)
                            logger.info("✓ All IPs enriched, pausing worker (check every 10 min)")
                    except:
                        pass
                return
            
            # Step 2: False IPs exist → active mode (2 min)
            if current_job:
                try:
                    if current_job.trigger.interval.total_seconds() != 120:
                        scheduler.reschedule_job("geo_enrich", trigger="interval", minutes=2)
                        logger.info(f"✓ {false_count} IPs to enrich, resuming active mode (2 min interval)")
                except:
                    pass
            
            # Step 3: Process multiple batches to reach ~45 calls/min rate limit
            # At 2 min interval, we can make up to 1.5 API calls (45 / 30)
            # So estimate ~1-2 batches per 2-min cycle is safe, use 300 IPs (3 batches) to be aggressive
            enricher = RealIPGeoEnricher()
            batch_size = 100
            max_batches_per_cycle = 3  # Up to 300 IPs per 2-min cycle
            
            for batch_num in range(max_batches_per_cycle):
                # Get next batch of unenriched IPs
                threats_to_enrich = db.query(ThreatFeed).filter(
                    ThreatFeed.has_real_coordinates == False
                ).limit(batch_size).all()
                
                if not threats_to_enrich:
                    logger.info(f"Geo-enrichment: completed all {max_batches_per_cycle} batches")
                    break
                
                # Enrich with error handling
                enriched_count = 0
                failed_count = 0
                
                try:
                    real_coords = enricher.enrich_batch(threats_to_enrich)
                    for threat in threats_to_enrich:
                        try:
                            enricher.apply_enrichment(threat, real_coords)
                            if threat.latitude and threat.longitude:
                                threat.has_real_coordinates = True
                                enriched_count += 1
                            db.commit()
                        except Exception as e:
                            logger.warning(f"Enrich failed for {threat.ip}: {e}")
                            failed_count += 1
                            db.rollback()
                except Exception as e:
                    logger.warning(f"Batch {batch_num + 1} enrichment failed: {e}")
                    failed_count = len(threats_to_enrich)
                
                total_enriched += enriched_count
                total_failed += failed_count
                
                logger.info(
                    f"Geo-enrichment batch {batch_num + 1}: processed={len(threats_to_enrich)}, "
                    f"enriched={enriched_count}, failed={failed_count}"
                )
            
            if total_enriched > 0 or total_failed > 0:
                logger.info(
                    f"Geo-enrichment cycle complete: total_enriched={total_enriched}, "
                    f"total_failed={total_failed}"
                )
        
        except Exception as e:
            logger.error(f"Geo-enrichment job crashed: {e}", exc_info=True)
        finally:
            db.close()
    
    scheduler.add_job(_geo_enrich_job, "interval", minutes=2, id="geo_enrich",
                      coalesce=True, max_instances=1, name="Geo-Enrichment Worker")
    
    scheduler.start()
    logger.info("✓ Scheduler started (refresh: 5 min, geo-enrich: 2/10 min adaptive)")
    
    # Execute refresh job immediately on startup (get AbuseIPDB blacklist)
    try:
        logger.info("→ Running initial threat feed refresh on startup (AbuseIPDB blacklist)...")
        _refresh_job()
        logger.info("✓ Initial threat feed refresh completed")
    except Exception as e:
        logger.warning(f"Initial refresh job failed (non-critical): {e}")
    
    # Execute geo-enrich job immediately on startup
    try:
        logger.info("→ Running initial geo-enrichment on startup...")
        _geo_enrich_job()
        logger.info("✓ Initial geo-enrichment completed")
    except Exception as e:
        logger.error(f"Initial geo-enrichment failed: {e}", exc_info=True)
    
    yield
    
    # Shutdown: cleanup
    scheduler.shutdown(wait=False)
    logger.info("✓ Scheduler shutdown")


app = FastAPI(title="ThreatLens API1 - Collector", lifespan=lifespan)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins (adjust in production)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routes
app.include_router(feeds.router, prefix="/feeds", tags=["Feeds"])


@app.get("/")
def root():
    return {"message": "API1 Collector running"}

