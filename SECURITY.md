# PairRight Relay security policy

## Report privately

Use **Security → Report a vulnerability** on [the repository security page](https://github.com/kali-guru/PairRight-Relay/security) when that option is available. If the button is absent, open an issue asking the maintainer for a private contact channel. Keep the issue free of technical details and personal information.

In the private report, include the release or commit, platform, expected behavior, observed behavior and potential impact. Use only disposable accounts and synthetic files. Never include passphrases, private keys, encrypted backups, session cookies, pairing codes, real receipts, user documents or deployment secrets.

## Supported builds

Use the latest tagged release for classroom demonstrations. Fixes go to the current development branch and the next release. Older versions have no separate maintenance branch. This is an educational application without an independent security audit. Use test data.

## Dependency and image scanning

Every push, every pull request and a weekly schedule audit the Python packages, the vendored JavaScript and the container image. A known vulnerability in a Python package, a moderate or worse one in the JavaScript, or a high or critical one with an available fix in the image stops publication. Image results appear in the repository's code scanning alerts. Dependabot proposes updates each week.

## Protect your data

- Compare the relay fingerprint with the operator's copy and confirm the username and eight pairing digits over an independent channel before sending.
- Keep your encrypted backup and passphrase separate. Save files you need before expiry or rotation. Rotation and revocation remove the account's active transfers.
- Take a warning about changed keys seriously. Call the person before you approve a transfer to them.
- Stop using the relay if its fingerprint changes unexpectedly. If you lose a device, contact the operator privately to discuss revocation.
- Use HTTPS for cross-network demonstrations. Keep the authority password separate from the server data and verify backups in isolation.

The relay can see account names, routing, timing and approximate sizes. The server normally supplies the browser code. [Check it or run your own copy](docs/verify-client.md) if you do not fully trust the host. A signed receipt acknowledges a package and cannot establish that a person read the file. See the [trust model](docs/protocol.md) and [operator guide](docs/hosting.md).
