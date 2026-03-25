# GeoIP Data

This directory contains GeoIP databases used for IP enrichment.

## IP2Location LITE DB5 CSV

The threat feed collector uses IP2Location LITE DB5 CSV for offline geolocation enrichment.

### Download Instructions

The LITE version is **free** and doesn't require any registration.

1. Visit: https://lite.ip2location.com/
2. Click "Download" for DB5 CSV (the free LITE version)
3. Accept the license agreement
4. Download and extract the ZIP file
5. Copy `IP2LOCATION-LITE-DB5.CSV` to this directory

### File Format

Expected filename: `IP2LOCATION-LITE-DB5.CSV`

The CSV should have these columns:
- `ip_from`: Start IP (as integer)
- `ip_to`: End IP (as integer)
- `country_code`: 2-letter country code
- `country_name`: Country name
- `state_name`: State/Province name
- `city_name`: City name
- `latitude`: Latitude coordinate
- `longitude`: Longitude coordinate
- `timezone`: Timezone
- `isp`: ISP name

### Optional but Recommended

If the CSV file is not present, the threat feed collector will still work, but:
- IPs won't be enriched with latitude/longitude
- GeoIP enricher will log warnings
- Functionality remains intact (just missing geolocation data)

### Size

The LITE version is approximately 8-10 MB (uncompressed).
