# Kibana dashboard guide

The original team chose Kibana Lens and Discover instead of a second web application because the event data and maps were already in the Elastic Stack. The documented dashboard had three main areas: live attack activity, honeypot overview, and AI intrusion detection.

## Create a data view

1. Open Kibana in your authorised lab.
2. Go to **Stack Management → Data Views → Create data view**.
3. Name it `Hive AI Dashboard`.
4. Use `hive-ml-alerts` as the index pattern.
5. Select `@timestamp` as the timestamp field.

## Recommended AI panels

| Panel | Lens type | Configuration |
|---|---|---|
| AI Anomalies | Metric | Count filtered by `is_anomaly: true` |
| Average AI score | Metric | Average of `ai_score` |
| Severity tiles | Metric | One per `severity` value: low, medium, high, critical |
| Detections over time | Vertical stacked bar | X: `@timestamp`; Y: Count; breakdown: `severity`; filter `is_anomaly: true` |
| Attack types | Horizontal bar | Top values of `attack_type`; filter `is_anomaly: true` |
| AI Security Alerts | Discover saved search | `src_ip`, `attack_type`, `severity`, `ai_score`, `src_country`, `honeypots`; sort by `ai_score` descending |

Example KQL filters:

```text
is_anomaly : true
severity : "critical"
attack_type : "Brute Force"
```

## Add to your main dashboard

Open the existing H.I.V.E dashboard in edit mode and add the AI visualisations. Save a copy under a new name before editing so an upstream T-Pot dashboard restore does not overwrite your customised layout. Use a consistent time range across all visualisations.

## Export saved objects

After validating the dashboard, use **Stack Management → Saved Objects → Export** to export the data view, visualisations and dashboard as an `.ndjson` file. Treat the export as potentially containing environment metadata and review it before sharing.

## Interpretation

A metric tile is a count of records in the selected time range, not a measure of model accuracy. The average score is not a probability. Severity labels reflect historical thresholds and must be recalibrated if the model or data source changes.
