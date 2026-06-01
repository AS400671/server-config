#!/usr/bin/python3 -u
# -*- coding: utf-8 -*-

"""
connectivity_check.py

Simple tool for checking BIRD connectivity (for personal use)
Developed by AS400671 (https://stypr.network/)

Example protocol description:
    protocol bgp constant6 {
        description "The Constant Company LLC | 1G | US";
        local as my_asn;
        source address my_ipv6;
        ...
    }
"""

import os
import re
import sys
import json
import time
import fcntl
import socket
import sqlite3
import logging
import tempfile
import subprocess
from contextlib import contextmanager
from ipaddress import ip_address, ip_network, IPv4Address

import requests

from config import (
    CONNECT_VERSION,
    BIRDC_BINARY,
    VNSTAT_BINARY,
    DB_PATH,
    OUTPUT_PATH,
    LOCK_PATH,
    UPSTREAM_PROTOCOLS, 
    PEERINGDB_NET, 
    PEERINGDB_API, 
    VNSTAT_INTERFACE, 
    VNSTAT_HOURS, 
    STATIC_PROTOCOLS
)

# ---------------------------------------------------------------------------
# Init
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

# Network timeouts (seconds)
HTTP_TIMEOUT = 10
WHOIS_TIMEOUT = 10
BIRDC_TIMEOUT = 15
VNSTAT_TIMEOUT = 15

# ASN cache TTL: re-fetch entries older than this
ASN_CACHE_TTL_SECONDS = 30 * 24 * 3600  # 30 days

# Valid BIRD protocol name: leading letter, then alnum/underscore.
PROTOCOL_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

# Match e.g. "[AS13335i]" / "[AS13335?]" / "[AS13335*]" at end of route line.
ROUTE_ASN_RE = re.compile(r"\[AS([0-9]+)[i*?]\]")

# Upstream set lookup, coerce to set for O(1) membership in case config gave a list.
UPSTREAM_PROTOCOLS = frozenset(UPSTREAM_PROTOCOLS)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def validate_ipaddress(target):
    """Return 'v4', 'v6', or '' for an invalid address."""
    try:
        return "v4" if isinstance(ip_address(target), IPv4Address) else "v6"
    except ValueError:
        return ""


def is_private_prefix(prefix):
    """
    True if the prefix falls in non-globally-routable space (RFC1918, loopback,
    link-local, ULA fc00::/7, etc.). Used to keep internal routes out of the
    list of announcements. Malformed input is treated as private so it can't
    slip through.
    """
    try:
        return ip_network(prefix, strict=False).is_private
    except ValueError:
        return True


def is_valid_protocol_name(name):
    """
    BIRD protocol names are restricted; reject anything outside that grammar.
    """
    return bool(name) and PROTOCOL_NAME_RE.match(name) is not None


def run_birdc_command(command):
    """
    Run a birdc command in restricted mode and return its stdout.
    Returns "" on failure, after logging.
    """
    try:
        result = subprocess.run(
            [BIRDC_BINARY, "-r", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=True,
            timeout=BIRDC_TIMEOUT,
        )
        return result.stdout
    except subprocess.TimeoutExpired:
        log.error("birdc command timed out: %s", command)
    except subprocess.CalledProcessError as exc:
        log.error("birdc command failed (%s): %s", command, exc.output)
    except FileNotFoundError:
        log.error("birdc binary not found at %s", BIRDC_BINARY)
    return ""


def atomic_write(path, data, mode=0o644):
    """Write `data` to `path` atomically. readers never see a partial file."""
    directory = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".connectivity-", dir=directory)
    try:
        with os.fdopen(fd, "w") as fp:
            fp.write(data)
        # mkstemp creates files at 0600; relax so the web server can read it.
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        # Clean up the temp file if rename failed.
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


@contextmanager
def single_instance_lock(lock_path):
    """
    Refuse to run if another instance already holds the lock.
    Exits the process with code 0 if locked (this is a benign condition for cron).
    """
    fp = open(lock_path, "w")
    try:
        try:
            fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log.info("Another instance is running; exiting.")
            fp.close()
            sys.exit(0)
        yield
    finally:
        try:
            fcntl.flock(fp, fcntl.LOCK_UN)
        finally:
            fp.close()


# ---------------------------------------------------------------------------
# ASN database
# ---------------------------------------------------------------------------

class ASNDatabase:
    """SQLite-backed cache of ASN -> {country, name, updated_at}."""

    SCHEMA = """
        CREATE TABLE IF NOT EXISTS asn (
            asn        TEXT PRIMARY KEY,
            country    TEXT,
            name       TEXT,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
    """

    def __init__(self, db_path=DB_PATH, ttl_seconds=ASN_CACHE_TTL_SECONDS):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(db_path, timeout=10)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.executescript(self.SCHEMA)
        # Backfill updated_at if migrating from an old schema lacking the column.
        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(asn)")}
        if "updated_at" not in cols:
            self.conn.execute("ALTER TABLE asn ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;")
        self.conn.commit()
        self.ttl = ttl_seconds

    def fetch_fresh(self):
        """Return {asn: {country, name}} for entries newer than TTL."""
        cutoff = int(time.time()) - self.ttl
        cur = self.conn.execute(
            "SELECT asn, country, name FROM asn WHERE updated_at >= ?",
            (cutoff,),
        )
        return {row[0]: {"country": row[1], "name": row[2]} for row in cur}

    def upsert_many(self, records):
        """records: iterable of (asn, country, name)."""
        if not records:
            return
        now = int(time.time())
        self.conn.executemany(
            "INSERT INTO asn(asn, country, name, updated_at) VALUES(?, ?, ?, ?) "
            "ON CONFLICT(asn) DO UPDATE SET "
            "country=excluded.country, name=excluded.name, updated_at=excluded.updated_at",
            [(asn, country, name, now) for asn, country, name in records],
        )
        self.conn.commit()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


# ---------------------------------------------------------------------------
# PeeringDB / bgp.tools
# ---------------------------------------------------------------------------

def list_total_peers():
    """
    Retrieve a set of peer ASNs reachable via the IXes we sit on.
    Returns a set of stringified ASNs, or an empty set on failure.
    """
    headers = {"Authorization": f"Api-Key {PEERINGDB_API}"}
    output = set()
    try:
        net_resp = requests.get(
            f"https://www.peeringdb.com/api/net/{PEERINGDB_NET}",
            headers=headers,
            timeout=HTTP_TIMEOUT,
        )
        net_resp.raise_for_status()
        net_data = net_resp.json()

        for ixp in net_data["data"][0].get("netixlan_set", []):
            ixp_resp = requests.get(
                f"https://www.peeringdb.com/api/ixlan/{ixp['ix_id']}",
                headers=headers,
                timeout=HTTP_TIMEOUT,
            )
            ixp_resp.raise_for_status()
            ixp_data = ixp_resp.json()
            for net in ixp_data["data"][0].get("net_set", []):
                output.add(str(net["asn"]))
    except (requests.RequestException, KeyError, IndexError, ValueError) as exc:
        log.error("Error fetching total peers from PeeringDB: %s", exc)
    return output


def fetch_asn_info(asn_list, db_manager):
    """
    Look up ASN info from bgp.tools, caching results in SQLite.
    Returns {asn: {country, name}} for the requested asns (best-effort).
    """
    cached = db_manager.fetch_fresh()
    missing = [asn for asn in asn_list if asn not in cached]

    if not missing:
        return cached

    payload = (
        "begin\nverbose\n"
        + "\n".join(f"as{asn}" for asn in missing)
        + "\nend\n"
    ).encode()

    recv_data = b""
    try:
        with socket.create_connection(("bgp.tools", 43), timeout=WHOIS_TIMEOUT) as sock:
            sock.sendall(payload)
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                recv_data += chunk
    except (socket.timeout, socket.error, OSError) as exc:
        log.error("bgp.tools whois lookup failed: %s", exc)
        return cached

    records = []
    for line in recv_data.split(b"\n"):
        if not line:
            continue
        parts = [p.strip() for p in line.split(b"|")]
        if len(parts) < 7:
            continue
        asn_key = parts[0].decode(errors="replace")
        # Skip header row and anything not numeric.
        if not asn_key.isdigit():
            continue
        country = parts[3].decode(errors="replace").lower()
        name = parts[-1].decode(errors="replace")
        cached[asn_key] = {"country": country, "name": name}
        records.append((asn_key, country, name))

    try:
        db_manager.upsert_many(records)
    except sqlite3.Error as exc:
        log.error("Failed to update ASN cache: %s", exc)

    return cached


# ---------------------------------------------------------------------------
# vnstat
# ---------------------------------------------------------------------------

def fetch_vnstat(interface=VNSTAT_INTERFACE, hours=VNSTAT_HOURS):
    """
    Run `vnstat -i <iface> --json h <hours>` and return the parsed dict with the
    noisy top-level 'vnstatversion' key stripped out. Returns {} on failure.
    """
    try:
        result = subprocess.run(
            [VNSTAT_BINARY, "-i", interface, "--json", "h", str(hours)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=True,
            timeout=VNSTAT_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        log.error("vnstat command timed out")
        return {}
    except subprocess.CalledProcessError as exc:
        log.error("vnstat command failed: %s", exc.output)
        return {}
    except FileNotFoundError:
        log.error("vnstat binary not found at %s", VNSTAT_BINARY)
        return {}

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        log.error("Failed to parse vnstat JSON: %s", exc)
        return {}

    # Drop the version field and keep jsonversion + interfaces.
    data.pop("vnstatversion", None)
    return data


# ---------------------------------------------------------------------------
# BIRD parsing
# ---------------------------------------------------------------------------

def parse_protocol_output(output):
    """
    Parse `birdc show proto all <protocol>` output.
    Returns {'asn', 'provider', 'version', 'ip'} (any field may be empty).
    """
    version = ""
    asn = ""
    provider = ""
    ip_addr = ""

    for raw in output.splitlines():
        line = raw.strip()
        if not version:
            m = re.search(r"Neighbor address:\s+([0-9a-f.:]+)", line)
            if m:
                version = validate_ipaddress(m.group(1))
        if not asn:
            m = re.search(r"Neighbor AS:\s+([0-9]+)", line)
            if m:
                asn = m.group(1)
        if not provider:
            m = re.search(r"Description:\s+(.+)", line)
            if m:
                provider = m.group(1).strip()
        if not ip_addr:
            m = re.search(r"Source address:\s+([0-9a-f.:]+)", line)
            if m:
                ip_addr = m.group(1).strip()
        if version and asn and provider and ip_addr:
            break

    if not provider:
        provider = "? | ? | ?"

    return {"asn": asn, "provider": provider, "version": version, "ip": ip_addr}


def _split_provider(provider):
    """
    Parse 'Name | Speed | Country' into a 3-tuple with safe defaults.
    """
    parts = [p.strip() for p in provider.split("|")]
    name = parts[0] if parts else ""
    speed = parts[1] if len(parts) > 1 and parts[1] not in ("", "?") else "?"
    country = parts[2].lower() if len(parts) > 2 and parts[2] not in ("", "?") else "?"
    return name, speed, country


def _bgp_protocols():
    """
    Return a list of all configured BGP protocol names.
    """
    protocols = []
    for raw in run_birdc_command("show proto").splitlines():
        parts = raw.split()
        if len(parts) >= 2 and parts[1] == "BGP":
            protocols.append(parts[0])
    return protocols


def _static_protocols():
    """
    Return the Static protocol names to read announcements from.

    If STATIC_PROTOCOLS is configured, use it verbatim. Otherwise auto-detect
    every protocol whose type is 'Static' in `show proto`.
    """
    if STATIC_PROTOCOLS:
        return list(STATIC_PROTOCOLS)

    protocols = []
    for raw in run_birdc_command("show proto").splitlines():
        parts = raw.split()
        if len(parts) >= 2 and parts[1] == "Static":
            protocols.append(parts[0])
    return protocols


def list_exchanges():
    """
    Return {protocol_name: {asn, ip, version, provider, speed, country}}
    for every non-upstream BGP session.
    """
    result = {}
    for proto in _bgp_protocols():
        if proto in UPSTREAM_PROTOCOLS:
            continue

        data = parse_protocol_output(run_birdc_command(f"show proto all {proto}"))
        name, speed, country = _split_provider(data["provider"])

        # Skip sessions where the description is missing (bgp.tools and similar).
        if speed == "?":
            continue

        if not data["version"] or not data["asn"]:
            log.warning("Skipping %s: incomplete protocol data", proto)
            continue

        # Default speed/country only when we have *some* description but missing fields.
        if speed == "?":
            speed = "1G"
        if country == "?":
            country = "us"

        result[proto] = {
            "asn": data["asn"],
            "ip": data["ip"],
            "version": data["version"],
            "provider": name,
            "speed": speed,
            "country": country,
        }
    return result


def list_peers(protocol):
    """
    Return {'v4': {asn: info}, 'v6': {asn: info}} for routes learned from `protocol`.
    """
    result = {"v4": {}, "v6": {}}

    if not is_valid_protocol_name(protocol):
        log.warning("Refusing unsafe protocol name: %r", protocol)
        return result

    output = run_birdc_command(f"show route protocol {protocol}")
    lines = output.splitlines()

    # birdc output begins with a header (BIRD version + table name); skip 3 lines.
    for line in lines[3:]:
        row = line.split()
        if len(row) < 2:
            continue

        prefix, status = row[0], row[1]
        if status == "unreachable":
            continue

        m = ROUTE_ASN_RE.search(row[-1])
        if not m:
            continue
        asn = m.group(1)

        ip_part = prefix.split("/")[0]
        version = validate_ipaddress(ip_part)
        if version not in ("v4", "v6"):
            continue

        if asn in result[version]:
            continue

        result[version][asn] = {"type": "downstream", "name": "", "country": ""}

    return result


def list_upstream():
    """
    Return upstream peers, keyed by IP version then ASN.
    """
    result = {"v4": {}, "v6": {}}

    for proto in _bgp_protocols():
        if proto not in UPSTREAM_PROTOCOLS:
            continue

        data = parse_protocol_output(run_birdc_command(f"show proto all {proto}"))
        if not data["version"] or not data["asn"]:
            log.warning("Skipping upstream %s: incomplete protocol data", proto)
            continue

        name, speed, country = _split_provider(data["provider"])
        if speed == "?":
            speed = "1G"
        if country == "?":
            country = "us"

        result[data["version"]][data["asn"]] = {
            "type": "upstream",
            "name": "",
            "provider": name,
            "country": country,
            "speed": speed,
        }
    return result


def list_downstream(exchanges):
    """
    Walk every exchange and return downstream peers, annotated with the exchange.
    """
    server_peers = {"v4": {}, "v6": {}}
    for exchange in exchanges:
        peers = list_peers(exchange)
        for version, asn_dict in peers.items():
            for asn, info in asn_dict.items():
                info["exchange"] = exchange
                server_peers[version][asn] = info
    return server_peers


def list_announcements():
    """
    Return the prefixes this router originates, grouped by IP version:

        {
            "v4": [{"prefix": "198.18.0.0/24", "protocol": "static4"}, ...],
            "v6": [{"prefix": "2606:4700::/44", "protocol": "static5"}, ...],
        }

    Pulled from the Static protocols (static4/static5/... by default), since
    those are where your own announced routes are injected before being exported
    to upstreams. If you'd rather report what is actually exported toward a given
    upstream session, swap the command for `show route export <upstream_proto>`.

    Private / non-globally-routable prefixes (RFC1918, loopback, ULA, the
    documentation ranges, ...) are filtered out via is_private_prefix().
    """
    result = {"v4": [], "v6": []}
    seen = {"v4": set(), "v6": set()}

    for proto in _static_protocols():
        if not is_valid_protocol_name(proto):
            log.warning("Refusing unsafe protocol name: %r", proto)
            continue

        output = run_birdc_command(f"show route protocol {proto}")
        # Skip the 3-line header, same as list_peers().
        for line in output.splitlines()[3:]:
            row = line.split()
            if not row:
                continue

            prefix = row[0]
            # Continuation lines (via/dev/...) have no prefix in the first column.
            if "/" not in prefix:
                continue

            ip_part = prefix.split("/")[0]
            version = validate_ipaddress(ip_part)
            if version not in ("v4", "v6"):
                continue

            # skip some ips
            if ip_part in ["2001:19f0:ffff::1"]:
                continue

            # Don't report internal routes (RFC1918, loopback, ULA, ...).
            if is_private_prefix(prefix):
                continue

            if prefix in seen[version]:
                continue
            seen[version].add(prefix)
            result[version].append({"prefix": prefix, "protocol": proto})

    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def gather_connectivity(db_manager):
    """
    Build the connectivity dict and merge in ASN info.

    Output shape (must match what the dashboard frontend expects):
        {
            "connections": {
                "upstreams":     {"v4": {...}, "v6": {...}},
                "downstreams":   {"v4": {...}, "v6": {...}},
                "exchanges":     {proto: {...}, ...},
                "announcements": {"v4": [...], "v6": [...]},
                "vnstat":        {...}   # vnstat --json output, sans vnstatversion
            }
        }
    """
    connections = {
        "upstreams": list_upstream(),
        "downstreams": list_downstream(list_exchanges()),
    }

    asn_set = set()
    for peer_type in ("upstreams", "downstreams"):
        for version in connections[peer_type]:
            asn_set.update(connections[peer_type][version].keys())

    asn_info = fetch_asn_info(sorted(asn_set), db_manager)

    for peer_type in ("upstreams", "downstreams"):
        for peers in connections[peer_type].values():
            for asn, info in peers.items():
                meta = asn_info.get(asn)
                if not meta:
                    continue
                if not info.get("country"):
                    info["country"] = meta["country"]
                if not info.get("name"):
                    info["name"] = meta["name"]

    # Original script calls list_exchanges() again at the end
    # so the "exchanges" key reflects current state independent of downstream walk.
    connections["exchanges"] = list_exchanges()
    connections["announcements"] = list_announcements()
    connections["vnstat"] = fetch_vnstat()

    return {"connections": connections, "version": CONNECT_VERSION}


def main():
    with single_instance_lock(LOCK_PATH):
        try:
            with ASNDatabase() as db:
                connectivity = gather_connectivity(db)
        except Exception as exc:
            log.exception("Failed to gather connectivity: %s", exc)
            return 1

        payload = json.dumps(connectivity)
        try:
            atomic_write(OUTPUT_PATH, payload)
            log.info("Connectivity data written to %s", OUTPUT_PATH)
        except OSError as exc:
            log.error("Failed to write %s: %s", OUTPUT_PATH, exc)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())