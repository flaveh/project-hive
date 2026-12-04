# Source-code map

| Path | Responsibility |
|---|---|
| `hive-ml/hive_common.py` | Configuration, Elasticsearch helper, IP filtering, field mapping, event normalisation and feature aggregation |
| `hive-ml/hive_export.py` | Reads raw JSONL or Elasticsearch events and writes normalised events/features CSVs |
| `hive-ml/hive_isolation_forest.py` | Fits Isolation Forest from the aggregated feature CSV |
| `hive-ml/hive_score.py` | Loads model, reuses feature builder, scores, assigns severity and rule labels, optional Elasticsearch indexing |
| `hive-ml/hive_abuseipdb.py` | Optional cached IP reputation lookups with a daily cap |
| `hive-ml/make_sample_logs.py` | Creates synthetic, documentation-only test events |
| `deploy/hive_score.crontab` | Example Ubuntu cron schedule; review before enabling |
| `tests/` | Unit tests for parsing, filtering, features, and safe defaults |

## Main data path

`make_sample_logs.py` → `hive_export.py` → `hive_isolation_forest.py` → `hive_score.py` → optional `hive-ml-alerts` → Kibana.

## Generated files

CSV/JSONL outputs, `.joblib` models, AbuseIPDB cache, `.env`, logs and Python virtual environments are generated locally and must not be committed. See `.gitignore`.
