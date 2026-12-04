# Security, privacy and responsible operation

Project HIVE is intentionally designed to observe traffic directed at decoy services. Because a honeypot may be compromised, the deployment objective is containment and evidence preservation rather than protecting a production environment.

## Lab requirements

- Use a dedicated host or VM on an isolated network segment.
- Do not place personal, school, business, production, or sensitive data on the honeypot.
- Restrict management interfaces to named administrators using a private path, VPN, or source-IP allow-list.
- Keep Elasticsearch local/private. Never expose its API directly to the public internet.
- Apply outbound restrictions at the network boundary to reduce the risk of a compromised container reaching third parties.
- Monitor storage, retention, compute costs and unexpected outbound traffic.
- Preserve console access while changing SSH settings, and validate host configuration before restarting services.
- Treat every captured command, file, username and event field as untrusted data. Never execute captured files or commands.

## Data handling

Telemetry may contain public IP addresses, usernames, attempted passwords, commands, URLs, geolocation and metadata. Define what you collect, who can view it, how long you retain it, how it is exported, and how you securely delete it. Use synthetic data in issues and pull requests.

## Third-party enrichment

AbuseIPDB enrichment sends an IP address to an external provider. It is disabled by default in the public workflow and requires `--abuseipdb`. Review privacy requirements, provider terms, rate limits and organisational approval before enabling it.

## Responsible-use boundary

Only run T-Pot on infrastructure you own or are authorised to administer. Do not use HIVE to probe, scan, access, disrupt or retaliate against other systems. HIVE has no automatic blocking or response feature.
