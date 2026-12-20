# Security policy

Privately report concerns using GitHub private vulnerability reporting when available. Otherwise ask for a private channel in a public issue without posting sensitive details. Include the release, operating system, expected decision and a small invented example. Never post customer SBOMs, tokens, DB files or signing keys.

Use the latest reviewed 1.x patch for pilots. Maintenance is best effort. No response SLA, certification or compliance guarantee is provided.

This release trusts one local host, the enrollment administrator, the source and delivery operators, accurate clocks and your external checkpoint store. Do not expose the loopback API to untrusted networks. Keep other containers away from its network. File hashes are evidence about bytes. They cannot establish issuer identity, completeness, actual deployment, package safety or the truth of operator claims. SHA256SUMS must be authenticated independently of the download.

If a host or signing key may have been compromised, stop review and external promotion, preserve the external evidence, quarantine the host and reconcile the customer destination. Follow the [recovery guide](docs/maintenance.md) and rotate affected keys before resuming.
