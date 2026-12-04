# Glossary

| Term | Meaning in Project HIVE |
|---|---|
| Honeypot | A decoy service designed to attract and record activity for research |
| T-Pot | An open-source multi-honeypot platform that bundles many decoy services and visualisation tools |
| Telemetry | Structured events and metadata produced by the decoy services |
| Elasticsearch | Search and analytics engine used to store and query event documents |
| Logstash | Event pipeline that ingests and transforms logs |
| Kibana | Interface used to explore and visualise Elastic data |
| Normalisation | Mapping different source event fields into one common schema |
| Feature engineering | Converting events into numeric measurements suitable for a model |
| Time window | A fixed interval used to group events; HIVE's original interval is five minutes |
| Isolation Forest | An unsupervised model that identifies points that are easy to isolate in random partitions |
| Contamination | An Isolation Forest parameter that estimates the share of outliers in the training data |
| Anomaly score | A numeric measure of how unusual a row is relative to the fitted model |
| Severity | A rule-based band based on how far the anomaly score is above the model threshold |
| Rule-based label | A readable category attached from event evidence after anomaly scoring |
| Idempotency | Repeating a write for the same logical record does not create a duplicate |
| TEST-NET | Reserved IPv4 address ranges intended for documentation and examples, not real hosts |
