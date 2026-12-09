import os

# Tests never reach out to download the offline IP geolocation database.
os.environ.setdefault("GEOIP_DOWNLOAD", "off")
