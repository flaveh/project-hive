"""
Shared code for the HIVE ML pipeline.

    hive_export.py  ->  pulls T-Pot logs, normalises them, writes hive_features.csv
                        (the training set for hive_isolation_forest.py)
    hive_score.py   ->  pulls recent logs, builds the SAME features, runs the
                        saved model and writes results to Elasticsearch for Kibana

Both scripts build features with build_features() below, so the model is always
scored on features made exactly the way it was trained.
"""

import ipaddress
import json
import os
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
load_dotenv(HERE / ".env")


# ---------------------------------------------------------------- settings ---

ES_URL = os.getenv("ES_URL", "http://127.0.0.1:64298")
ES_INDEX = os.getenv("ES_INDEX", "logstash-*")
ES_API_KEY = os.getenv("ELASTIC_API_KEY", "").strip()
TIME_WINDOW = os.getenv("TIME_WINDOW", "5min")
ALLOW_TEST_NETS = os.getenv("ALLOW_TEST_NETS", "false").strip().lower() in {"1", "true", "yes"}
TEST_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
))

# The five columns the Isolation Forest is trained on. Order matters.
FEATURES = [
    "event_count",
    "unique_ports",
    "failed_logins",
    "unique_usernames",
    "commands_count",
]

# Exclude loopback by default. Add infrastructure, collector, and analyst IPs
# specific to your own authorised lab through EXCLUDE_IPS in .env. No deployment-
# specific address is shipped in the public source tree.
EXCLUDE_IPS = {"127.0.0.1"} | {
    ip.strip() for ip in os.getenv("EXCLUDE_IPS", "").split(",") if ip.strip()
}

# T-Pot's own management ports (SSH 64295, web UI/Kibana 64297, Elasticsearch
# 64298, etc). Traffic to these is the team logging in, not an attack, so it is
# dropped whatever IP it comes from - works from home, school or anywhere.
MGMT_PORTS = {
    int(p) for p in os.getenv("MGMT_PORTS", "64294,64295,64296,64297,64298,64299").split(",")
    if p.strip()
}

# Only pull the fields we use - T-Pot documents are large.
SOURCE_FIELDS = [
    "@timestamp", "timestamp", "type", "eventid", "event_type",
    "src_ip", "source.ip", "dest_port", "dst_port", "destination.port",
    "username", "user.name", "input", "command", "process.command_line",
    "message", "alert.signature", "alert.category", "alert.severity",
    "geoip.country_name", "geoip.location",
    "geoip.geo.country_name", "geoip.geo.location",
]

# Cowrie event ids -> normalised event kind
COWRIE_KINDS = {
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.command.failed": "command",
    "cowrie.session.connect": "connect",
    "cowrie.session.closed": "disconnect",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_upload": "file_upload",
    "cowrie.client.version": "client_version",
}


# ----------------------------------------------------------- Elasticsearch ---

def connect_es():
    """Connect to T-Pot's Elasticsearch (ES_URL in .env) and fail with a clear hint if it is down."""
    from elasticsearch import Elasticsearch

    kwargs = {"api_key": ES_API_KEY} if ES_API_KEY else {}
    es = Elasticsearch(ES_URL, request_timeout=60, **kwargs)
    if not es.ping():
        raise ConnectionError(
            f"Cannot reach Elasticsearch at {ES_URL}. On the VM check "
            "`curl http://127.0.0.1:64298`; from a laptop make sure the SSH "
            "tunnel is running."
        )
    return es


def fetch_logs(es, start, end):
    """Yield raw T-Pot documents with @timestamp in [start, end)."""
    from elasticsearch.helpers import scan

    query = {
        "query": {"range": {"@timestamp": {
            "gte": start.isoformat(), "lt": end.isoformat()}}},
        "_source": SOURCE_FIELDS,
    }
    for hit in scan(es, index=ES_INDEX, query=query, size=2000):
        yield hit["_source"]


def read_jsonl(path):
    """Yield raw documents from a .jsonl file (offline testing, no VM needed)."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                doc = json.loads(line)
                yield doc.get("_source", doc)


# ------------------------------------------------------------- normalising ---

def find_field(log, names):
    """Return the first field found, as flat ('src_ip') or nested ('source.ip')."""
    for name in names:
        if name in log and log[name] is not None:
            return log[name]
        value = log
        for part in name.split("."):
            if not isinstance(value, dict) or part not in value:
                value = None
                break
            value = value[part]
        if value is not None:
            return value
    return None


def is_external(ip):
    """True for a public IP, or a reserved TEST-NET IP in the offline demo."""
    if ip is None:
        return False
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if str(address) in EXCLUDE_IPS or address.is_loopback or address.is_link_local:
        return False
    if ALLOW_TEST_NETS and any(address in network for network in TEST_NETS):
        return True
    return address.is_global


def _geo_point(value):
    """Normalise a GeoIP location into {'lat','lon'} for a Kibana geo_point."""
    if isinstance(value, dict) and "lat" in value and "lon" in value:
        return {"lat": value["lat"], "lon": value["lon"]}
    if isinstance(value, (list, tuple)) and len(value) == 2:  # [lon, lat]
        return {"lat": value[1], "lon": value[0]}
    return None


def normalise_event(log):
    """Turn one raw T-Pot document (any honeypot or Suricata) into one flat row."""
    honeypot = str(find_field(log, ["type"]) or "unknown")
    eventid = str(find_field(log, ["eventid"]) or "")
    event_type = str(find_field(log, ["event_type"]) or "")
    message = str(find_field(log, ["message"]) or "").lower()
    command = find_field(log, ["input", "process.command_line", "command"])
    if command is not None and not str(command).strip():
        command = None

    if eventid.startswith("cowrie."):
        kind = COWRIE_KINDS.get(eventid, eventid.removeprefix("cowrie."))
    elif honeypot.lower() == "suricata":
        kind = "alert" if event_type == "alert" else (event_type or "flow")
    elif command is not None:
        kind = "command"
    elif any(w in message for w in ("login", "auth", "password")) and \
            any(w in message for w in ("fail", "invalid", "denied")):
        kind = "login_failed"
    else:
        kind = "connect"

    src_ip = find_field(log, ["src_ip", "source.ip"])
    port = find_field(log, ["dest_port", "dst_port", "destination.port"])

    return {
        "timestamp": find_field(log, ["@timestamp", "timestamp"]),
        "honeypot": honeypot,
        "event_kind": kind,
        "source_ip": str(src_ip) if src_ip is not None else None,
        "destination_port": port,
        "username": find_field(log, ["username", "user.name"]),
        "command": command,
        "has_command": int(command is not None),
        "failed_login": int(kind == "login_failed"),
        "signature": find_field(log, ["alert.signature"]),
        "alert_category": find_field(log, ["alert.category"]),
        "country": find_field(log, ["geoip.country_name", "geoip.geo.country_name"]),
        "location": _geo_point(find_field(log, ["geoip.location", "geoip.geo.location"])),
    }


def build_events(logs):
    """Raw documents -> normalised events DataFrame (attacker traffic only)."""
    df = pd.DataFrame([normalise_event(log) for log in logs])
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce", format="ISO8601")
    df["destination_port"] = pd.to_numeric(df["destination_port"], errors="coerce")
    df = df.dropna(subset=["timestamp", "source_ip"])
    df = df[df["source_ip"].map(is_external)]                 # drop private, Azure and excluded IPs
    df = df[~df["destination_port"].isin(MGMT_PORTS)].copy()  # drop the team's own admin logins
    df["time_window"] = df["timestamp"].dt.floor(TIME_WINDOW)
    return df


# ---------------------------------------------------------------- features ---

def _unique(s, limit=20):
    """Sorted distinct non-empty values, capped so one noisy IP can't bloat a document."""
    vals = sorted({str(v) for v in s.dropna() if str(v)})
    return vals[:limit]


def _most_common(s):
    """Most frequent value (used for the top Suricata signature)."""
    s = s.dropna()
    return s.value_counts().index[0] if len(s) else None


def _first(s):
    """First non-empty value (country and map location are the same for every event of an IP)."""
    s = s.dropna()
    return s.iat[0] if len(s) else None


def build_features(events, with_context=False):
    """One row per source IP per time window.

    The FEATURES columns are what the model sees. with_context=True adds extra
    columns (honeypots hit, Suricata signatures, country...) used only for
    labelling and display in Kibana - they never go into the model.
    """
    keys = ["time_window", "source_ip"]
    if events.empty:
        return pd.DataFrame(columns=keys + FEATURES)

    aggs = dict(
        event_count=("source_ip", "size"),
        unique_ports=("destination_port", "nunique"),
        failed_logins=("failed_login", "sum"),
        unique_usernames=("username", "nunique"),
        commands_count=("has_command", "sum"),
    )
    if with_context:
        aggs.update(
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
            honeypots=("honeypot", _unique),
            ports=("destination_port", lambda s: sorted({int(p) for p in s.dropna()})[:20]),
            usernames=("username", lambda s: _unique(s, 10)),
            top_signature=("signature", _most_common),
            alert_categories=("alert_category", _unique),
            country=("country", _first),
            location=("location", _first),
        )
    return events.groupby(keys, as_index=False).agg(**aggs)
