# Connect HIVE to an authorised T-Pot lab

This guide assumes you already operate a T-Pot host in a lab you own or are authorised to administer. It is not required for the synthetic offline quickstart.

## 1. Confirm platform compatibility

The original HIVE implementation used Ubuntu Server 24.04 LTS, T-Pot 24.04.1 and Elasticsearch 9.3.5. The bundled Python Elasticsearch client was pinned to major version 9. For a different T-Pot release, check its Elasticsearch server version first and use a compatible client major version. Do not expose Elasticsearch externally to make the connection work.

## 2. Prepare the Python environment

On the Ubuntu T-Pot host, use a dedicated project directory and Python virtual environment. Copy only the `hive-ml/` source files to the host through an approved private transfer method.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
mkdir -p "$HOME/project-hive/hive-ml/logs"
cd "$HOME/project-hive/hive-ml"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-live.txt
cp .env.example .env
nano .env
```

Set `ALLOW_TEST_NETS=false`. Configure `ES_URL` to the local Elasticsearch endpoint, the correct `ES_INDEX`, an API key if required, and `EXCLUDE_IPS` with only your own lab/management addresses. Do not copy values from the original project deployment. Keep `.env` private.

## 3. Verify local connectivity and server version

Use the local endpoint reported by your T-Pot configuration. For the original HIVE build, Elasticsearch was reachable on loopback port 64298; that port can differ in another release.

```bash
curl --fail --silent http://127.0.0.1:64298/
```

If authentication or TLS is enabled, use the method configured for your own host. Do not turn off authentication or bind Elasticsearch to a public interface to simplify the connection. Confirm the reported server version and match the Python client.

## 4. Export authorised events and train

```bash
source .venv/bin/activate
python hive_export.py --lookback 7d
python hive_isolation_forest.py
```

Only export telemetry your lab policy permits you to retain. Raw exports can contain IP addresses, commands, usernames and other sensitive event data; keep them off public Git repositories.

## 5. Dry-run the scorer first

```bash
python hive_score.py --lookback 15min --dry-run --out review_results.csv
```

Inspect the output, validate filtering and the severity bands, and confirm that the target index and analyst workflow are correct.

## 6. Explicitly enable indexing

Only after review, and only within your authorised lab:

```bash
python hive_score.py --lookback 15min --write
```

Optional third-party enrichment requires a separate explicit opt-in:

```bash
python hive_score.py --lookback 15min --dry-run --abuseipdb
```

This sends flagged source IPs to AbuseIPDB. Review provider terms and your privacy policy before using it.

## 7. Scheduling

An illustrative cron entry is in `deploy/hive_score.crontab`. Read and adapt it before enabling. Use a process lock, separate log file, retention policy, and monitoring. Make sure the service account can read the model and `.env` but cannot accidentally publish them. A scheduled command using `--write` is intentionally an explicit, reviewed decision.
