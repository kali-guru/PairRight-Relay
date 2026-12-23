# Release history

## [v0.2.0](https://github.com/kali-guru/PairRight-Relay/releases/tag/v0.2.0)

- Issue standard X.509 certificates for both account keys, with a signed revocation list. Existing accounts receive them during the upgrade.
- Prove possession of both keys during enrollment. Let operators require single-use tokens or approve each key by fingerprint.
- Warn when the keys behind a familiar name change, and remember the relay authority from the first use.
- Pair with a QR code that also commits to the sender's keys.
- Encrypt files over 4 MiB in separate authenticated parts and raise the default transfer limit to 256 MiB.
- Bound total storage, free disk space, accounts, transfers and simultaneous uploads.
- Add a Security page with live verification results.
- Publish a client bundle with tools to verify a relay's page or replace it with a local copy.
- Sign release manifests and build provenance. Scan dependencies and the container image on every change and each week.
- Redesign the interface for phones and desktops with bundled open-source fonts, light and dark themes, English and Nepali, and an installable offline app.

## [v0.1.1](https://github.com/kali-guru/PairRight-Relay/releases/tag/v0.1.1)

- Run the relay with a read-only container filesystem and a temporary workspace.
- Apply browser privacy controls and tell browsers to use HTTPS for one year on the configured HTTPS host.
- Remove expired temporary records during idle cleanup as well as on API requests.
- Add backup restoration, offline receipt and response-header tests. Enforce code quality, coverage and container checks before publishing.
- Add dependency update schedules, contribution guidance and a security reporting policy.

## [v0.1.0](https://github.com/kali-guru/PairRight-Relay/releases/tag/v0.1.0)

- Introduce separate Send, Receive and History views, temporary visibility and private pairing codes.
- Support encrypted messages and multi-file transfers with local previews and signed receipts.
- Publish multi-platform Docker images and downloadable Linux bundles with checksums.
