# Security policy

## Supported scope

This repository is an educational research prototype. Security reports are welcome for issues in the code or documentation that could expose secrets, mishandle untrusted input, or create unsafe defaults.

## Reporting

Please use GitHub's private vulnerability reporting feature if it is enabled for the repository. Otherwise, contact the repository maintainers through a private channel listed on the GitHub profile. Do not post secrets, private telemetry, real allow-lists, or sensitive deployment details in public issues.

## Data and secret handling

- Never commit API keys, passwords, tokens, `.env`, raw logs, captured payloads, or trained models built from non-public data.
- Treat all honeypot event content as untrusted. Do not execute commands or files found in telemetry.
- Use synthetic fixtures for tests and issue examples.
- Review staged files before every push.

## Disclosure expectations

Please include a concise impact description, affected file/version, and safe reproduction information. Do not include exploit payloads or instructions that could be used against third-party systems.
