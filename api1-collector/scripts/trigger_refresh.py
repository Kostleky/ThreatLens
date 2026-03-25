#!/usr/bin/env python3
"""Trigger threat feed refresh"""

import requests
import json
import sys
from datetime import datetime

def trigger_refresh():
    """Call the /feeds/refresh endpoint"""
    url = "http://localhost:8001/feeds/refresh"
    
    print(f"[{datetime.now().isoformat()}] Triggering feed refresh...")
    
    try:
        response = requests.post(url, timeout=60)
        
        if response.status_code == 200:
            data = response.json()
            print(f"[{datetime.now().isoformat()}] ✅ Refresh successful:")
            print(json.dumps(data, indent=2))
            
            # Extract important metrics
            if 'stats' in data:
                stats = data['stats']
                print(f"\n📊 Results:")
                print(f"   Total threats: {stats.get('total_threats', 'N/A')}")
                print(f"   DShield threats: {stats.get('sources', {}).get('DShield/ISC', 0)}")
                print(f"   Spamhaus threats: {stats.get('sources', {}).get('Spamhaus DROP', 0)}")
                
                if 'confidence_ranges' in stats:
                    ranges = stats['confidence_ranges']
                    print(f"\n📈 Confidence ranges:")
                    for source, conf in ranges.items():
                        print(f"   {source}: {conf['min']:.1f} - {conf['max']:.1f} (avg: {conf['avg']:.1f})")
                
                if 'geoip_coverage' in stats:
                    geo = stats['geoip_coverage']
                    print(f"\n🌍 GeoIP coverage: {geo['enriched']}/{geo['total']} ({geo['percentage']:.1f}%)")
            
            return True
        else:
            print(f"[{datetime.now().isoformat()}] ❌ Error: {response.status_code}")
            print(response.text)
            return False
            
    except requests.exceptions.ConnectionError:
        print(f"[{datetime.now().isoformat()}] ❌ Could not connect to {url}")
        print("Make sure the API container is running: docker-compose ps")
        return False
    except Exception as e:
        print(f"[{datetime.now().isoformat()}] ❌ Error: {e}")
        return False

if __name__ == "__main__":
    success = trigger_refresh()
    sys.exit(0 if success else 1)
