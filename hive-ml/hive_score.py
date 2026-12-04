"""
HIVE live scoring - connects the Isolation Forest to Kibana.

Every run (cron, every 5 minutes):
  1. pulls the last few completed 5-minute windows of T-Pot logs
  2. builds the same features the model was trained on (hive_common.build_features)
  3. scores each source IP with the saved model
  4. adds a severity band, a rule-based attack type, and AbuseIPDB reputation
  5. writes the results to the Elasticsearch index `hive-ml-alerts`,
     which the Kibana "AI Intrusion Detection" panels read from

Re-running is safe: each result has a fixed ID (window + IP), so a window
scored twice is overwritten, never duplicated.

Examples
    python hive_score.py                          # normal cron run (last 15 min)
    python hive_score.py --lookback 24h           # backfill a day for the dashboard
    python hive_score.py --input sample.jsonl --dry-run   # offline test, writes CSV only
"""

import argparse
import hashlib
import os
from datetime import datetime, timezone

import joblib
import pandas as pd

import hive_common as hc
import hive_abuseipdb

MODEL_PATH = os.getenv("MODEL_PATH", str(hc.HERE / "hive_isolation_forest.joblib"))
ML_INDEX = os.getenv("ML_INDEX", "hive-ml-alerts")
INDEX_NORMAL = os.getenv("INDEX_NORMAL", "true").lower() == "true"

# Severity = how far an anomaly's score is past the model's own cut-off.
# Defaults are the Sprint 3 values tuned on live traffic; override in .env.
# Re-tune after retraining by looking at the "score distribution" printout.
SEV_MEDIUM = float(os.getenv("SEV_MEDIUM", "0.04"))
SEV_HIGH = float(os.getenv("SEV_HIGH", "0.10"))
SEV_CRITICAL = float(os.getenv("SEV_CRITICAL", "0.17"))
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Attack-type rules: an IP touching this many ports in 5 min is a port scan,
# and this many failed logins or usernames is brute force.
PORT_SCAN_MIN = int(os.getenv("PORT_SCAN_MIN", "10"))
BRUTE_FORCE_MIN = int(os.getenv("BRUTE_FORCE_MIN", "3"))
# T-Pot honeypots that emulate web servers (any hit counts as a web attack)
WEB_HONEYPOTS = {"tanner", "snare", "h0neytr4p", "wordpot", "galah", "go-pot", "hellpot", "honeyaml"}

# Elasticsearch field types for the hive-ml-alerts index. src_ip is typed "ip"
# and geo_location "geo_point" so Kibana can filter by IP and draw a map.
MAPPING = {"properties": {
    "@timestamp": {"type": "date"},
    "window_end": {"type": "date"},
    "first_seen": {"type": "date"},
    "last_seen": {"type": "date"},
    "scored_at": {"type": "date"},
    "src_ip": {"type": "ip"},
    "src_country": {"type": "keyword"},
    "geo_location": {"type": "geo_point"},
    "honeypots": {"type": "keyword"},
    "dest_ports": {"type": "integer"},
    "usernames": {"type": "keyword"},
    "top_signature": {"type": "keyword"},
    "alert_categories": {"type": "keyword"},
    "attack_type": {"type": "keyword"},
    "severity": {"type": "keyword"},
    "severity_rank": {"type": "integer"},
    "is_anomaly": {"type": "boolean"},
    "classification": {"type": "keyword"},
    "ai_score": {"type": "float"},
    "ai_threshold": {"type": "float"},
    "model_version": {"type": "keyword"},
    **{f: {"type": "integer"} for f in hc.FEATURES},
    "abuse_confidence": {"type": "integer"},
    "abuse_total_reports": {"type": "integer"},
    "abuse_isp": {"type": "keyword"},
    "abuse_usage_type": {"type": "keyword"},
}}


# ------------------------------------------------------------------ model ---

def load_model():
    model = joblib.load(MODEL_PATH)
    trained_on = list(getattr(model, "feature_names_in_", hc.FEATURES))
    if trained_on != hc.FEATURES:
        raise SystemExit(
            f"Model was trained on {trained_on} but the pipeline builds {hc.FEATURES}. "
            "Retrain with hive_export.py + hive_isolation_forest.py."
        )
    with open(MODEL_PATH, "rb") as f:
        version = hashlib.sha256(f.read()).hexdigest()[:12]
    return model, version


def score(model, feats):
    """Add ai_score, ai_threshold, is_anomaly, severity and attack_type to each row."""
    X = feats[hc.FEATURES].fillna(0)
    # score_samples is the standard Isolation Forest anomaly score, negated:
    # -score_samples runs 0..1 and higher = more anomalous.
    feats["ai_score"] = (-model.score_samples(X)).round(4)
    feats["ai_threshold"] = round(-model.offset_, 4)
    feats["is_anomaly"] = model.predict(X) == -1
    feats["classification"] = feats["is_anomaly"].map({True: "anomaly", False: "typical_activity"})
    margin = feats["ai_score"] - feats["ai_threshold"]
    feats["severity"] = "none"
    feats.loc[feats["is_anomaly"], "severity"] = "low"
    feats.loc[feats["is_anomaly"] & (margin >= SEV_MEDIUM), "severity"] = "medium"
    feats.loc[feats["is_anomaly"] & (margin >= SEV_HIGH), "severity"] = "high"
    feats.loc[feats["is_anomaly"] & (margin >= SEV_CRITICAL), "severity"] = "critical"
    feats["severity_rank"] = feats["severity"].map(SEVERITY_RANK)
    feats["attack_type"] = feats.apply(attack_type, axis=1)
    return feats


def attack_type(row):
    """Label what the IP was doing, from the log evidence (the model can't name attacks)."""
    sig = " ".join([str(row.get("top_signature") or "")] + list(row.get("alert_categories") or [])).upper()
    honeypots = {h.lower() for h in (row.get("honeypots") or [])}
    if row["commands_count"] > 0:
        return "Post-Login Commands"
    if any(w in sig for w in ("EXPLOIT", "CVE-", "MALWARE", "TROJAN", "SHELLCODE")):
        return "Exploit Attempt"
    if row["failed_logins"] >= BRUTE_FORCE_MIN or row["unique_usernames"] >= BRUTE_FORCE_MIN:
        return "Brute Force"
    if honeypots & WEB_HONEYPOTS or "WEB" in sig or "HTTP" in sig:
        return "Web Attack"
    if row["unique_ports"] >= PORT_SCAN_MIN or "SCAN" in sig:
        return "Port Scan"
    return "Probe / Other"


# -------------------------------------------------------------- reporting ---

def to_docs(feats, version, window):
    """Yield (document id, document) pairs for the hive-ml-alerts index.

    The id is window start + source IP, so re-scoring the same window
    overwrites the old result instead of creating a duplicate.
    """
    now = datetime.now(timezone.utc).isoformat()
    for r in feats.to_dict("records"):
        start = r["time_window"]
        doc = {
            "@timestamp": start.isoformat(),
            "window_end": (start + window).isoformat(),
            "first_seen": r["first_seen"].isoformat(),
            "last_seen": r["last_seen"].isoformat(),
            "scored_at": now,
            "src_ip": r["source_ip"],
            "src_country": r.get("country"),
            "geo_location": r.get("location"),
            "honeypots": r["honeypots"],
            "dest_ports": r["ports"],
            "usernames": r["usernames"],
            "top_signature": r.get("top_signature"),
            "alert_categories": r["alert_categories"],
            "attack_type": r["attack_type"],
            "severity": r["severity"],
            "severity_rank": int(r["severity_rank"]),
            "is_anomaly": bool(r["is_anomaly"]),
            "classification": r["classification"],
            "ai_score": float(r["ai_score"]),
            "ai_threshold": float(r["ai_threshold"]),
            "model_version": version,
            **{f: int(r[f]) for f in hc.FEATURES},
        }
        for k in ("abuse_confidence", "abuse_total_reports", "abuse_isp", "abuse_usage_type"):
            if pd.notna(r.get(k)):
                doc[k] = int(r[k]) if k in ("abuse_confidence", "abuse_total_reports") else r[k]
        # drop empty fields - Elasticsearch rejects NaN
        doc = {k: v for k, v in doc.items() if isinstance(v, (list, dict)) or pd.notna(v)}
        yield f"{start:%Y%m%dT%H%M}_{r['source_ip']}", doc


def write_to_es(es, docs):
    """Create hive-ml-alerts on first use, then bulk-index the results."""
    from elasticsearch.helpers import bulk

    if not es.indices.exists(index=ML_INDEX):
        es.indices.create(index=ML_INDEX, mappings=MAPPING)
        print(f"Created index {ML_INDEX}")
    ok, errors = bulk(
        es,
        ({"_index": ML_INDEX, "_id": _id, "_source": doc} for _id, doc in docs),
        raise_on_error=False,
    )
    print(f"Indexed {ok:,} results into {ML_INDEX}")
    for e in errors[:5]:
        print("  index error:", e)


def summary(feats):
    """Print a run summary (this is what lands in logs/hive_score.log)."""
    anom = feats[feats["is_anomaly"]]
    print(f"\nScored {len(feats):,} IP-windows, {len(anom):,} anomalies "
          f"(model cut-off {feats['ai_threshold'].iat[0]})")
    print("Score distribution:", feats["ai_score"].describe(percentiles=[.5, .9, .98]).round(3).to_dict())
    if len(anom):
        print("\nSeverity:", anom["severity"].value_counts().to_dict())
        print("Attack types:", anom["attack_type"].value_counts().to_dict())
        cols = ["time_window", "source_ip", "attack_type", "severity", "ai_score"] + hc.FEATURES
        print("\nTop anomalies:")
        print(anom.sort_values("ai_score", ascending=False)[cols].head(10).to_string(index=False))


# ------------------------------------------------------------------- main ---

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--lookback", default="15min", help="completed time to score, e.g. 15min, 24h (default 15min)")
    p.add_argument("--input", help="score raw documents from a .jsonl file instead of Elasticsearch")
    p.add_argument("--write", action="store_true", help="write results to Elasticsearch (default: dry run)")
    p.add_argument("--dry-run", action="store_true", help="explicitly keep this run read-only (default)")
    p.add_argument("--out", help="also save scored rows to this CSV")
    p.add_argument("--abuseipdb", action="store_true", help="opt in to external AbuseIPDB lookups for anomalous IPs")
    args = p.parse_args()

    model, version = load_model()
    window = pd.Timedelta(hc.TIME_WINDOW)
    es = None

    if args.input:
        logs = hc.read_jsonl(args.input)
    else:
        es = hc.connect_es()
        # only completed windows - the current 5 minutes is still filling up
        end = pd.Timestamp.now(tz="UTC").floor(window)
        start = end - pd.Timedelta(args.lookback)
        print(f"Scoring {start:%Y-%m-%d %H:%M} to {end:%H:%M} UTC")
        logs = hc.fetch_logs(es, start.to_pydatetime(), end.to_pydatetime())

    events = hc.build_events(logs)
    if events.empty:
        print("No attacker events in this period.")
        return

    feats = score(model, hc.build_features(events, with_context=True))

    if args.abuseipdb:
        rep = hive_abuseipdb.lookup_many(feats.loc[feats["is_anomaly"], "source_ip"])
        if rep:
            rep_df = pd.DataFrame.from_dict(rep, orient="index")
            feats = feats.join(rep_df, on="source_ip")
            print(f"AbuseIPDB: reputation added for {len(rep)} IPs")

    summary(feats)

    if args.out:
        feats.to_csv(args.out, index=False)
        print(f"\nSaved scored rows -> {args.out}")

    to_index = feats if INDEX_NORMAL else feats[feats["is_anomaly"]]
    if args.dry_run or not args.write:
        print(f"\nDry run: would index {len(to_index):,} results into {ML_INDEX}. Use --write only in an authorised lab.")
        return
    if es is None:
        es = hc.connect_es()
    write_to_es(es, to_docs(to_index, version, window))


if __name__ == "__main__":
    main()
