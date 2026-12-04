# HIVE machine-learning pipeline

This folder contains the Python pipeline that converts T-Pot Elasticsearch events into a normalised schema, creates five behavioural features per source IP per five-minute window, trains an Isolation Forest, and optionally writes scored documents to Elasticsearch for Kibana.

## Files

| File | Purpose |
|---|---|
| `hive_common.py` | Settings, Elasticsearch access, IP filtering, event normalisation, feature aggregation |
| `hive_export.py` | Export raw T-Pot documents or offline JSONL into event and feature CSVs |
| `hive_isolation_forest.py` | Train the unsupervised model |
| `hive_score.py` | Score new windows, add severity and heuristic attack labels, optional index write |
| `hive_abuseipdb.py` | Optional cached/rate-limited IP reputation enrichment |
| `make_sample_logs.py` | Generate synthetic logs from reserved TEST-NET addresses |
| `.env.example` | Non-secret local settings template |
| `requirements.txt` | Offline learning dependencies |
| `requirements-live.txt` | Additional Elasticsearch client dependency for authorised labs |

## Offline Ubuntu / Linux quickstart

From the repository root:

```bash
cd hive-ml
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Keep `ALLOW_TEST_NETS=true` for the synthetic exercise. Generate, export, train, then score:

```bash
python make_sample_logs.py
python hive_export.py --input sample_logs.jsonl
python hive_isolation_forest.py
python hive_score.py --input sample_logs.jsonl --dry-run --out hive_scored_results.csv
```

The test generator uses documentation-only IP ranges and no external systems. The pipeline accepts those reserved ranges only when `ALLOW_TEST_NETS=true`. Do not use that setting for live traffic.

## T-Pot / Ubuntu deployment

For Ubuntu Server installation of T-Pot, use the repository-level guide [T-Pot on Ubuntu Server](../docs/tpot-ubuntu-installation.md). The original HIVE project used Ubuntu Server 24.04 LTS and T-Pot 24.04.1; current T-Pot releases maintain their own supported-distribution list, so check it before choosing a new OS release.

For an authorised lab, copy this folder to the T-Pot host or use a private management connection. Install live dependencies only after checking the Elasticsearch server major version:

```bash
python3 -m pip install -r requirements-live.txt
cp .env.example .env
nano .env
```

Set `ALLOW_TEST_NETS=false`, configure your lab-specific `ES_URL`, API key and `EXCLUDE_IPS`, and confirm Elasticsearch is reachable only through localhost or a private tunnel. Train a model from authorised historical data:

```bash
python hive_export.py --lookback 7d
python hive_isolation_forest.py
```

The scorer is read-only by default. First check the proposed results:

```bash
python hive_score.py --lookback 15min --dry-run
```

Only after validating the target index and permissions, explicitly opt in to writing:

```bash
python hive_score.py --lookback 15min --write
```

Third-party AbuseIPDB checks are also opt-in and only run with `--abuseipdb`; these disclose queried IP addresses to AbuseIPDB. Review privacy, provider terms and organisational policy first.

## Scheduling

The example in `../deploy/hive_score.crontab` is a template, not a command to paste without review. It uses `--write` deliberately; confirm the index, network access, model path, and logging location before enabling scheduled indexing. Keep the process lock (`flock`) to avoid overlapping jobs.

## Field interpretation

- `ai_score`: higher values mean the window was more unusual to this trained model.
- `ai_threshold`: the model's current decision threshold.
- `is_anomaly`: model output for unusual behaviour, not a confirmed incident.
- `severity`: tuned severity band based on the margin above threshold.
- `attack_type`: ordered rule-based label; it is not produced by the Isolation Forest itself.
- `model_version`: short SHA-256 identifier for the model file used to score the row.

See [data-pipeline-and-model.md](../docs/data-pipeline-and-model.md) for the detailed explanation.
