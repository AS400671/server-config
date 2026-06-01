#!/usr/bin/python3 -u
#-*- coding: utf-8 -*-

CONNECT_VERSION = "v2.0.0-20260601"

# Get binaries
BIRDC_BINARY = "/usr/sbin/birdc"
VNSTAT_BINARY = "/usr/bin/vnstat"

# Files
DB_PATH = "/var/lib/stypr/asn.db"
OUTPUT_PATH = "/docker/caddy/www/status.json"
LOCK_PATH = "/var/run/connectivity_check.lock"

# Static protocols to read announced prefixes from.
# Leave empty to auto-detect every Static protocol (recommended — this picks up
# static4/static5/static6/... regardless of how you named them). Otherwise pin
# specific names, e.g. ("static4", "static5").
STATIC_PROTOCOLS = (
    "static4",
    "static5",
)

# Interface for vnstat
VNSTAT_INTERFACE = "eth0"
VNSTAT_HOURS = 24

# Set upstream BGP protocols
UPSTREAM_PROTOCOLS = [
    'ifog6',
    'ifog4',
    'constant4',
    'constant6',
    'virtua6',
    'virtua4',
    'frantech6',
    'frantech4',
]

# Get API key from peeringdb.com
PEERINGDB_NET = "29832"
PEERINGDB_API = ""
