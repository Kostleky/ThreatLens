from fastapi import FastAPI, HTTPException, Depends
from sqlalchemy.orm import Session
import ipaddress
import requests
import os

from schemas import (
    LookupRequest,
    LookupResponse,
    WatchlistCreate,
    WatchlistItem,
    AlertItem,
)
from database import Base, engine, get_db
from models import Lookup, Watchlist, Alert

app = FastAPI(title="API 2 - Investigator & Alerting")

Base.metadata.create_all(bind=engine)


@app.get("/")
def read_root():
    return {"message": "API 2 is running"}


@app.get("/health")
def health():
    return {"status": "ok"}


def detect_query_type(query: str) -> str:
    try:
        ipaddress.ip_address(query)
        return "ip"
    except ValueError:
        pass

    if "." in query and " " not in query:
        return "domain"

    return "unknown"


@app.get("/lookup")
def lookup(query: str, db: Session = Depends(get_db)):
    query_type = detect_query_type(query)

    if query_type == "unknown":
        raise HTTPException(
            status_code=400,
            detail="Query must be a valid IP address or domain"
        )

    lookup_entry = Lookup(
        query=query,
        type=query_type,
        status="checked"
    )
    db.add(lookup_entry)
    db.commit()
    db.refresh(lookup_entry)

    # Attempt to enrich lookup by querying API1 collector
    api1_target = os.getenv('API1_TARGET', 'http://api1:8001')
    try:
        r = requests.get(f"{api1_target}/feeds/live", timeout=5)
        if r.status_code == 200:
            body = r.json()
            items = body.get('data') if isinstance(body, dict) and body.get('data') is not None else body
            if isinstance(items, list):
                found = None
                for it in items:
                    if str(it.get('ip')) == query or str(it.get('address')) == query:
                        found = it
                        break
                if found:
                    # Return enriched payload expected by frontend
                    return {
                        'query': query,
                        'type': query_type,
                        'status': 'checked',
                        'ip': found.get('ip'),
                        'target': query,
                        'country': found.get('country'),
                        'isp': found.get('isp') or found.get('org') or '—',
                        'attack_type': found.get('source') or found.get('attack_type') or '—',
                        'score': found.get('confidence') or found.get('score') or 0,
                        'abuse_score': found.get('confidence') or found.get('score') or 0,
                        'total_reports': found.get('reports') or 0,
                        'last_seen': found.get('last_seen') or None,
                        'first_seen': None,
                        'confidence_score': found.get('confidence') or None,
                        'is_tor': False,
                        'is_vpn': False,
                        'is_proxy': False,
                        'is_whitelisted': False,
                        'ml_label': 'SUSPICIOUS' if (found.get('confidence') or 0) >= 70 else 'UNKNOWN',
                        'ml_confidence': round(found.get('confidence') or 0, 1),
                    }
    except Exception:
        pass

    # Fallback minimal response
    return LookupResponse(
        query=query,
        type=query_type,
        status="checked"
    )

@app.get("/watchlist", response_model=list[WatchlistItem])
def get_watchlist(db: Session = Depends(get_db)):
    return db.query(Watchlist).all()


@app.post("/watchlist", response_model=WatchlistItem)
def add_to_watchlist(data: WatchlistCreate, db: Session = Depends(get_db)):
    query_type = detect_query_type(data.value)

    if query_type == "unknown":
        raise HTTPException(
            status_code=400,
            detail="Value must be a valid IP address or domain"
        )

    existing = db.query(Watchlist).filter(Watchlist.value == data.value).first()
    if existing:
        raise HTTPException(
            status_code=400,
            detail="Value already exists in watchlist"
        )

    new_item = Watchlist(
        value=data.value,
        type=query_type,
        status="active"
    )

    db.add(new_item)
    db.commit()
    db.refresh(new_item)

    return new_item


@app.delete("/watchlist/{item_id}")
def delete_from_watchlist(item_id: int, db: Session = Depends(get_db)):
    item = db.query(Watchlist).filter(Watchlist.id == item_id).first()

    if not item:
        raise HTTPException(
            status_code=404,
            detail="Watchlist item not found"
        )

    db.delete(item)
    db.commit()

    return {"message": f"Watchlist item {item_id} deleted"}


@app.get("/alerts", response_model=list[AlertItem])
def get_alerts(db: Session = Depends(get_db)):
    # Only return active (open) alerts
    return db.query(Alert).filter(Alert.status == "open").all()


@app.post("/alerts/check", response_model=list[AlertItem])
def check_alerts(db: Session = Depends(get_db)):
    watchlist_items = db.query(Watchlist).all()
    new_alerts = []

    for item in watchlist_items:
        existing_alert = (
            db.query(Alert)
            .filter(Alert.watchlist_value == item.value)
            .first()
        )

        if not existing_alert:
            new_alert = Alert(
                watchlist_value=item.value,
                type=item.type,
                severity="medium",
                message=f"Suspicious activity detected for {item.value}",
                status="open"
            )
            db.add(new_alert)
            db.commit()
            db.refresh(new_alert)
            new_alerts.append(new_alert)

    return new_alerts


@app.post("/alerts/check-watchlist", response_model=list[AlertItem])
def check_watchlist_against_db1(db: Session = Depends(get_db)):
    """
    Compare all watchlist IPs with DB1 (API1 threat feed).
    Create/update alerts for matching entries with score > 80.
    """
    import requests
    
    watchlist_items = db.query(Watchlist).filter(Watchlist.type == "ip").all()
    alerts_created = []

    for item in watchlist_items:
        try:
            # Query API1 to get IP data from threat_feeds
            response = requests.get(
                f"http://api1:8001/feeds/live",
                params={"ip_search": item.value, "limit": 10},  # Get more results for exact match
                timeout=5
            )
            response.raise_for_status()
            data = response.json()
            
            # Check if IP found
            if data and data.get("data") and len(data["data"]) > 0:
                # Find exact IP match (ip_search is substring, need exact match)
                ip_data = None
                for entry in data.get("data", []):
                    if entry.get("ip") == item.value:
                        ip_data = entry
                        break
                
                # If no exact match, use first result (partial match)
                if not ip_data:
                    ip_data = data["data"][0]
                
                score = ip_data.get("confidence", 0)
                
                # Only create alert for score > 80
                if score <= 80:
                    continue
                
                existing = db.query(Alert).filter(
                    Alert.watchlist_value == item.value
                ).first()
                
                if existing:
                    # Update existing alert
                    if score >= 90:
                        existing.severity = "critical"
                    elif score >= 80:
                        existing.severity = "high"
                    elif score >= 60:
                        existing.severity = "medium"
                    else:
                        existing.severity = "low"
                    
                    attack_types = ip_data.get("attack_types", [])
                    attack_desc = attack_types[0] if attack_types else "Unknown"
                    existing.message = f"IP {item.value} detected with score {score:.0f} ({attack_desc})"
                    db.commit()
                    db.refresh(existing)
                    alerts_created.append(existing)
                else:
                    # Create new alert
                    if score >= 90:
                        severity = "critical"
                    elif score >= 80:
                        severity = "high"
                    elif score >= 60:
                        severity = "medium"
                    else:
                        severity = "low"
                    
                    attack_types = ip_data.get("attack_types", [])
                    attack_desc = attack_types[0] if attack_types else "Unknown"
                    
                    new_alert = Alert(
                        watchlist_value=item.value,
                        type="ip",
                        severity=severity,
                        message=f"IP {item.value} detected with score {score:.0f} ({attack_desc})",
                        status="open"
                    )
                    db.add(new_alert)
                    db.commit()
                    db.refresh(new_alert)
                    alerts_created.append(new_alert)
                    print(f"Alert created for {item.value}: {severity} (score {score})")
                        
        except Exception as e:
            # Log error but continue
            print(f"Error checking watchlist item {item.value}: {str(e)}")
            continue

    return alerts_created