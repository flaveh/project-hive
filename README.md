# Project HIVE

[![Project HIVE CI](https://github.com/flaveh/project-hive/actions/workflows/expand-source.yml/badge.svg)](https://github.com/flaveh/project-hive/actions/workflows/expand-source.yml)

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
    G --> H[hive-ml-alerts in Elasticsearch]
    H --> I[Kibana AI detection dashboards]
```

## What is included

- **`hive-ml/`** — Python source for settings, extraction, normalisation, feature engineering, model training, scoring, rule-based labels, and optional IP-reputation enrichment.
- **`docs/`** — employer brief, architecture, model explanation, Ubuntu T-Pot installation guide, offline learning quickstart, authorised lab integration, Kibana dashboard guide, glossary, and roadmap.
- **`tests/`** — unit tests for event parsing, filtering, feature windows, and the synthetic-data path.
- **`deploy/`** — example cron schedule for the scoring job.
- **`.github/workflows/`** — automated test workflow for pushes and pull requests.

## Learn HIVE without deploying a honeypot

The offline path uses synthetic events and does not require Azure, T-Pot, Elasticsearch, Kibana, public network exposure, or an API key.

1. Install Python 3.10 or newer.
2. Follow [docs/offline-quickstart.md](docs/offline-quickstart.md).
3. Review [docs/data-pipeline-and-model.md](docs/data-pipeline-and-model.md).
4. Run the unit tests with `python -m unittest discover -s tests -v`.

The scorer is read-only by default. Writing alerts to Elasticsearch requires an explicit `--write` option. AbuseIPDB enrichment is also opt-in.

## Deploying T-Pot

The installation guide is written for **Ubuntu Server** and Bash. It is separate from the local offline Python learning path. Only install T-Pot on a dedicated, isolated lab host you own or are authorised to operate. Do not expose a production system as a honeypot.

Start with [docs/tpot-ubuntu-installation.md](docs/tpot-ubuntu-installation.md), then follow [docs/authorised-lab-integration.md](docs/authorised-lab-integration.md) to configure the HIVE pipeline for an existing authorised lab.

## Historical experiment results

The technical report documented 360,864 honeypot events in a 24-hour collection and 515 anomalies in a later scoring run. These are results from the team's October 2026 experiment, not current live telemetry, a guarantee of accuracy, or an independently validated production detection rate. See [docs/employer-brief.md](docs/employer-brief.md) and [docs/limitations-and-roadmap.md](docs/limitations-and-roadmap.md).

## Security, privacy, and licensing

- Never commit `.env` files, API keys, credentials, captured telemetry, model binaries, or cloud deployment identifiers.
- The default learning workflow uses synthetic data. Only process logs that you are authorised to handle.
- Do not execute captured payloads.
- External reputation lookups disclose the queried IP to a third-party provider; review privacy and usage requirements before enabling them.
- No open-source license is included yet. Because the supplied project was created by multiple people, the rights holders must agree on licensing before redistribution or reuse permissions are granted. See [LICENSE-STATUS.md](LICENSE-STATUS.md).

## References

- [T-Pot by Telekom Security](https://github.com/telekom-security/tpotce)
- [scikit-learn Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Elasticsearch Python client](https://www.elastic.co/guide/en/elasticsearch/client/python-api/current/index.html)
- [Microsoft Azure documentation](https://learn.microsoft.com/azure/)
- [AbuseIPDB API](https://docs.abuseipdb.com/)
