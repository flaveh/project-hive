# Employer and technical reviewer brief

## Project summary

Project HIVE is a defensive cybersecurity research prototype that connects honeypot telemetry to a Python data pipeline, an unsupervised anomaly detector, and analyst-facing Kibana dashboards. Its central engineering challenge is to turn heterogeneous honeypot events into consistent, explainable, time-windowed signals and make the resulting model output usable alongside the original telemetry.

**Visual walkthrough:** [Project HIVE dashboard screenshots](screenshots.md) show the built honeypot overview, AI Intrusion Detection section, and historical Azure cost view from the team's technical report.

## Problem and approach

Internet-facing services receive routine scanning and authentication attempts. Signature-only monitoring can miss behaviour that does not match a known rule. HIVE captures activity in a decoy environment and uses an Isolation Forest to flag unusual source-IP behaviour without requiring an attack-labelled training set for the first model. Deterministic rules add an evidence-based context label after scoring.

## System design

1. T-Pot runs multiple containerised honeypot services and writes event logs.
2. Elasticsearch/Logstash stores and makes the events queryable.
3. `hive_common.py` maps different source-field conventions into one event schema, filters invalid/unwanted rows, and builds the common feature representation.
4. `hive_export.py` exports event-level and aggregated feature datasets.
5. `hive_isolation_forest.py` trains the unsupervised model.
6. `hive_score.py` applies the same features to new windows, calculates the anomaly score and severity band, assigns a heuristic attack label, and optionally indexes the result.
7. Kibana displays live telemetry and AI findings together.

## Model and features

The model uses five numerical features per source IP per five-minute window: `event_count`, `unique_ports`, `failed_logins`, `unique_usernames`, and `commands_count`. Context such as honeypot names, country, GeoIP location, Suricata signatures, and usernames is added after feature aggregation for analyst context; it is not fed into the Isolation Forest.

The documented experiment used 200 trees, `contamination=0.02`, and `random_state=42`. Its score threshold and severity bands are historical calibration values, not universal settings.

## Evidence from the documented experiment

| Measurement | Historical result |
|---|---:|
| 24-hour export (6 Oct 2026) | 360,864 events / 5,635 source IPs / 67 countries |
| Training period (5–15 Oct 2026) | 446,402 events aggregated into 26,055 rows |
| Scoring result | 515 anomalies from 26,026 scored windows |
| Severity split | 199 low / 164 medium / 71 high / 81 critical |

These are observations from the specific dataset and deployment described in the team's report. They are not independently re-measured in this public repository and should not be presented as accuracy, recall, precision, or production performance.

## Engineering considerations demonstrated

- Shared feature-building code prevents training/scoring schema drift.
- Cowrie success and failure events are separated rather than inferred from ambiguous message text alone.
- Public IPv4 filtering uses Python's `ipaddress` semantics rather than dropping an entire `172.0.0.0/8` range.
- The saved model's feature names are checked before scoring.
- Model file hashes are recorded in outputs for traceability.
- Stable document IDs make repeated scoring of a time window idempotent.
- A process lock prevents overlapping scheduled runs.
- Optional AbuseIPDB enrichment is limited to anomalous addresses and cached, but it is disabled in the offline walkthrough.

## What it does not claim

HIVE is not a production SIEM, a replacement for an IDS, or a production network defense. It does not block traffic or automatically respond to incidents. The report identifies limitations including fixed contamination, rule-based attack labels, a short training period, data gaps when the VM is stopped, possible model drift, single-region/single-VM architecture, and lack of automatic response.

## Suggested interview discussion

- Why use an unsupervised detector before a labelled dataset exists?
- Why must training and scoring use the same feature-building path?
- How can model contamination affect the volume of alerts?
- How would you build a labelled evaluation dataset and calculate precision/recall?
- How would you validate a rule-based label independently of the anomaly score?
- What controls are needed before collecting telemetry in a real organisation?

## Public portfolio note

This repository is a sanitised educational adaptation of the supplied Team 4 source archive. It excludes captured data, trained model binaries, credentials, cloud identifiers, and the original deployment file. Roles and individual contributions should be described only where the original team has agreed on attribution.
