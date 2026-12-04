# Offline quickstart (Ubuntu Server / Linux)

This path lets a learner explore the pipeline without deploying T-Pot or connecting to a live Elasticsearch server. All generated source addresses are reserved TEST-NET documentation ranges.

## Requirements

- Ubuntu Server or another Linux distribution with Python 3.10+
- A user account with `sudo` for installing packages
- A few hundred MB of free disk space
- Internet access to install Python packages

## Install prerequisites

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
```

## Clone and create a virtual environment

```bash
git clone https://github.com/flaveh/project-hive.git
cd project-hive/hive-ml
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Open `.env` and leave `ALLOW_TEST_NETS=true` for this synthetic exercise. It is a special test option to allow only the three RFC 5737 documentation ranges used in the sample fixture. Do not enable it for real telemetry.

## Run the pipeline

```bash
python make_sample_logs.py
python hive_export.py --input sample_logs.jsonl
python hive_isolation_forest.py
python hive_score.py --input sample_logs.jsonl --dry-run --out hive_scored_results.csv
```

What each step does:

1. Generates structured synthetic T-Pot-like event records.
2. Converts raw events into a normalised CSV and an aggregated feature CSV.
3. Fits the Isolation Forest and writes a local model file plus training scores.
4. Scores the same synthetic event file and writes results to a local CSV. The default is read-only with respect to Elasticsearch.

## Expected output files

- `sample_logs.jsonl`
- `hive_events.csv`
- `hive_features.csv`
- `hive_isolation_forest.joblib`
- `hive_scored_results.csv`

These are generated outputs and are ignored by Git. Do not publish live logs or model artifacts trained on private data.

## Troubleshooting

- **No events after filtering:** confirm `.env` contains `ALLOW_TEST_NETS=true`, then rerun `make_sample_logs.py` and `hive_export.py` from `hive-ml/`.
- **Missing package:** activate `.venv` and run `python -m pip install -r requirements.txt`.
- **No model file:** run `python hive_isolation_forest.py` after creating `hive_features.csv`.
- **Elasticsearch error:** the offline path should not connect to Elasticsearch. Do not run without `--input` unless you intend to use an authorised live lab.
