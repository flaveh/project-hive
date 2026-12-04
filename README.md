# Project HIVE

**Honeypot telemetry + unsupervised anomaly detection + Kibana dashboards.**

Project HIVE is a defensive cybersecurity research and learning project. It takes events collected by T-Pot honeypots, normalises them, derives behavioural features per source IP and five-minute window, scores unusual activity with a scikit-learn Isolation Forest, adds rule-based context labels, and presents results in Kibana.

> **Research prototype, not a production security product.** HIVE does not protect production networks, automatically block activity, or provide high availability. Use synthetic data for learning and deploy a honeypot only in an isolated lab you own or are explicitly authorised to operate.

## Start here

| Audience | Start with |
|---|---|
| Employers / technical reviewers | [Employer brief](docs/employer-brief.md) |
| Beginners / self-builders | [Offline quickstart](docs/offline-quickstart.md) |
| People deploying T-Pot | [T-Pot on Ubuntu Server](docs/tpot-ubuntu-installation.md) |
| People learning the ML design | [Data pipeline and model](docs/data-pipeline-and-model.md) |
| Kibana users | [Kibana dashboard guide](docs/kibana-dashboard-guide.md) |
| Contributors | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Architecture

```mermaid
flowchart TD
    A[T-Pot honeypot services] --> B[Elasticsearch / Logstash]
    B --> C[Extract and normalise events]
    C --> D[Aggregate five features per source IP / 5-minute window]
    D --> E[Isolation Forest]
    E --> F[Anomaly score and threshold]
    F --> G[Severity + rule-based context labels]
    G --> H[hive-ml-alerts index]
    H --> I[Kibana AI detection panels]
```

The same shared feature-building code is used for training and scoring to reduce feature drift. The Isolation Forest detects unusualness; a separate ordered rule set attaches labels such as `Brute Force`, `Port Scan`, and `Post-Login Commands`.

## Quick start: offline learning (Ubuntu Server / Linux)

The recommended first run is entirely local and uses synthetic events. It does not require Azure, T-Pot, Elasticsearch, Kibana, credentials, or a public network-facing service.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git

git clone https://github.com/flaveh/project-hive.git
cd project-hive/hive-ml
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Keep `ALLOW_TEST_NETS=true` in `.env` for the synthetic exercise. The generator uses reserved TEST-NET documentation address ranges rather than real internet hosts. Then run:

```bash
python make_sample_logs.py
python hive_export.py --input sample_logs.jsonl
python hive_isolation_forest.py
python hive_score.py --input sample_logs.jsonl --dry-run --out hive_scored_results.csv
```

The scorer defaults to dry-run mode and does not write to Elasticsearch unless you explicitly pass `--write`. Optional AbuseIPDB enrichment requires the explicit `--abuseipdb` flag and a configured key. See [Offline quickstart](docs/offline-quickstart.md).

## T-Pot installation is Ubuntu Server based

The original HIVE deployment used Ubuntu Server 24.04 LTS with T-Pot 24.04.1. For a new deployment, the official T-Pot project currently lists Ubuntu 26.04 Live Server among its supported images. Always check the [official T-Pot installation guide](https://github.com/telekom-security/tpotce#installation) for its current supported release and requirements before installing. All installation examples in this repository target **Ubuntu Server and Bash**.

Read [T-Pot on Ubuntu Server](docs/tpot-ubuntu-installation.md) before installing. T-Pot intentionally creates a large honeypot attack surface and changes host networking; use a dedicated VM, isolated network, strict management access, no sensitive data, and an approved budget. Do not expose the management interface or Elasticsearch directly to the public internet.

## Repository layout

```text
project-hive/
├── README.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── LICENSE-STATUS.md
├── SECURITY.md
├── docs/
├── hive-ml/
├── deploy/
├── tests/
└── .github/workflows/
```

## Historical results from the original team report

These figures describe the team's documented October 2026 experiment. They are not current live metrics, model accuracy, or a performance guarantee.

| Measurement | Documented result |
|---|---:|
| 24-hour export (6 Oct 2026) | 360,864 events / 5,635 source IPs / 67 countries |
| Training data (5–15 Oct 2026) | 446,402 events aggregated into 26,055 rows |
| Scoring run | 515 anomalies among 26,026 scored windows |
| Severity split | 199 low / 164 medium / 71 high / 81 critical |

The original model used 200 trees, `contamination=0.02`, `random_state=42`, and five behavioural features. Thresholds and severity bands were tuned for that dataset only. See [limitations and roadmap](docs/limitations-and-roadmap.md).

## Security, privacy and licensing

- Never commit `.env`, API keys, captured telemetry, CSV/JSONL exports, trained models, or private deployment details.
- Treat all collected content as untrusted. Never execute files or commands found in captured events.
- Only process telemetry you are allowed to collect and retain.
- External IP reputation queries disclose IP addresses to the third-party provider.
- The project has no open-source license yet. The original files identify a multi-person team project; rights holders must agree on public reuse and licensing first. See [LICENSE-STATUS.md](LICENSE-STATUS.md).

## References

- [T-Pot by Telekom Security](https://github.com/telekom-security/tpotce)
- [scikit-learn IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Elasticsearch Python client](https://www.elastic.co/guide/en/elasticsearch/client/python-api/current/index.html)
- [Microsoft Azure documentation](https://learn.microsoft.com/azure/)
- [AbuseIPDB API documentation](https://docs.abuseipdb.com/)

---

**Status:** educational research prototype / portfolio project. Contributions that improve reproducibility, safety, tests, model evaluation, and documentation are welcome once the rights holders select a license.
