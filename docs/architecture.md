# System architecture

## Purpose

Project HIVE captures activity directed at decoy services and converts the resulting event stream into analyst-facing anomaly findings. It is a research honeypot, not a protective control for production systems.

The original architecture illustration is intentionally not reproduced as an image in this public repository because it includes a historical public IP address and Azure resource identifiers. The flow below preserves the component relationships without publishing those old infrastructure details.

## Component flow

```mermaid
flowchart TD
    A["Untrusted internet activity"] --> B["T-Pot honeypot services"]
    B --> C["Elasticsearch / Logstash"]
    C --> D["Extract and normalise events"]
    D --> E["Build features per source IP / 5-minute window"]
    E --> F["Isolation Forest anomaly scoring"]
    F --> G["Severity and rule-based context labels"]
    G --> H["hive-ml-alerts index"]
    H --> I["Kibana AI detection dashboards"]
```

## Three trust zones

The original design separates:

1. **Untrusted internet:** scanners and other external hosts can connect to the deliberately exposed decoy services.
2. **Azure containment boundary:** a dedicated virtual network, subnet and network security group contain the VM. Egress restrictions are intended to limit the ability of a compromised decoy to reach unrelated third parties.
3. **Trusted administration:** team workstations access management services only through source-IP allow-lists or an approved private management path.

Do not reuse the original cloud address, resource names, or firewall rules. Build a separate isolated network for your own lab.

## Component flow details

1. T-Pot runs individual honeypot and supporting services in containers.
2. Honeypot events are written as structured records and shipped through Logstash into Elasticsearch indices (the original project used the `logstash-*` pattern).
3. `hive_export.py` and shared functions in `hive_common.py` extract, filter, normalise, and aggregate the data.
4. `hive_isolation_forest.py` trains the model from the exported feature data.
5. `hive_score.py` builds the same features for newer events, calculates anomaly score and severity, and adds rule-based attack context.
6. When explicitly enabled, the scorer writes output documents to `hive-ml-alerts`.
7. Kibana visualises both the honeypot telemetry and model output; using the same `src_ip` field allows common filtering.

## Original component inventory

The November 2026 technical document describes an Azure Standard_D4s_v3 VM (4 vCPU, 16 GB RAM, 128 GB SSD), Ubuntu Server 24.04 LTS, T-Pot 24.04.1, Docker, and Elasticsearch/Logstash/Kibana 9.3.5. The VM hosted 34 containers. This is a historical build record, not a current sizing recommendation. Current T-Pot requirements are maintained upstream; its README recommends 16 GB RAM and 256 GB SSD for a Hive deployment as a rule of thumb.

## Network and access design

The original design used high, non-default management ports, key-based SSH, web BasicAuth, allow-listed team IPs, local-only Elasticsearch API access, and outbound restrictions. The project also exported logs off the VM to reduce the risk of evidence loss. These settings must be adapted and verified in a new environment; do not copy original addresses or assume that port numbers alone are security controls.

## Data retention and operating model

The original VM used approximately seven days of Elasticsearch retention on its 128 GB disk and stored off-VM copies in Azure Storage. The deployment was deallocated outside collection windows to manage student-budget costs. A new build should define retention, backup, VM scheduling, egress limits and cost alerts before starting collection.
