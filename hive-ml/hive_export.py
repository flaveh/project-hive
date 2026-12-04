"""
HIVE export + normaliser  (Sprint 2: "Build export script" and
"Build parser and normaliser for Cowrie and Suricata logs")

Pulls T-Pot logs from Elasticsearch, normalises every honeypot and Suricata
event into one schema, and writes:

    hive_events.csv     one normalised row per log event   (dataset store)
    hive_features.csv   one row per source IP per 5 min    (model training set,
                        same columns hive_isolation_forest.py already reads)

Examples
    python hive_export.py                         # last 7 days from Elasticsearch
    python hive_export.py --lookback 48h
    python hive_export.py --raw-out sample.jsonl  # also save raw docs to work offline
    python hive_export.py --input sample.jsonl    # offline: read saved docs, no VM
"""

import argparse
import json
from datetime import datetime, timezone

import pandas as pd

import hive_common as hc


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--lookback", default="7d", help="how far back to export, e.g. 48h, 7d (default 7d)")
    p.add_argument("--input", help="read raw documents from a .jsonl file instead of Elasticsearch")
    p.add_argument("--raw-out", help="also save the raw documents to this .jsonl file")
    p.add_argument("--events-out", default="hive_events.csv")
    p.add_argument("--features-out", default="hive_features.csv")
    args = p.parse_args()

    # Source of raw documents: a saved .jsonl file (offline) or live Elasticsearch
    if args.input:
        logs = hc.read_jsonl(args.input)
        print(f"Reading raw logs from {args.input}")
    else:
        es = hc.connect_es()
        end = datetime.now(timezone.utc)
        start = end - pd.Timedelta(args.lookback)
        logs = hc.fetch_logs(es, start, end)
        print(f"Connected. Exporting {hc.ES_INDEX} from {start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC")

    if args.raw_out:
        logs = _tee(logs, args.raw_out)

    # Normalise every honeypot's format into one table and drop our own traffic
    events = hc.build_events(logs)
    print(f"{len(events):,} attacker events after removing private/management IPs")
    if events.empty:
        print("Nothing to export.")
        return

    out = events.drop(columns=["location"]).sort_values("timestamp")
    out.to_csv(args.events_out, index=False)
    print(f"Saved normalised events  -> {args.events_out}")

    # Group events into one row per IP per 5 minutes: the model's training set
    features = hc.build_features(events)
    features.to_csv(args.features_out, index=False)
    print(f"Saved {len(features):,} feature rows -> {args.features_out}")

    print("\nEvents by honeypot:")
    print(events["honeypot"].value_counts().head(15).to_string())
    print("\nEvents by kind:")
    print(events["event_kind"].value_counts().to_string())


def _tee(logs, path):
    """Pass documents through unchanged while also writing each one to a .jsonl file."""
    with open(path, "w", encoding="utf-8") as f:
        for log in logs:
            f.write(json.dumps(log, default=str) + "\n")
            yield log
    print(f"Saved raw documents -> {path}")


if __name__ == "__main__":
    main()
