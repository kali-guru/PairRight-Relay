# PairRight Relay

[![Security, quality and release checks](https://github.com/kali-guru/PairRight-Relay/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kali-guru/PairRight-Relay/actions/workflows/ci.yml)

[Download a release](https://github.com/kali-guru/PairRight-Relay/releases/latest) · [Docker package](https://github.com/kali-guru/PairRight-Relay/pkgs/container/pairright-relay) · [Build and test results](https://github.com/kali-guru/PairRight-Relay/actions/workflows/ci.yml)

A self-hosted web app for sending files and text across networks with end-to-end encryption. Every account has **Send**, **Receive**, **History** and **Security**. Connect with a QR code or a typed code, or make your account visible for five minutes to accept requests on the same relay. The sender checks the account name and matching digits before the browser uploads anything from the selected file or message.

![An encrypted transfer between a laptop and a phone](relay/static/route.svg)

The browser generates the keys, signs transfers, encrypts content and verifies receipts. A small Flask and SQLite relay stores encrypted packages for up to 24 hours. The sender can download a receipt signed by the recipient's device. The interface works in English and Nepali, follows a light, dark or system theme, and can be installed as an app on a phone or computer.

**Use test data.** This is an educational implementation with its own online demo authority. It has not had an independent security audit. The relay can see account names, routing, approximate sizes and timing. It normally serves the JavaScript too, so read how to [check or replace the served client](docs/verify-client.md) and [the trust model](docs/protocol.md) before deploying.

## Use a prebuilt release

Download the appropriate **Linux bundle** and `SHA256SUMS` from [Releases](https://github.com/kali-guru/PairRight-Relay/releases/latest). Choose AMD64 for `x86_64` or ARM64 for `aarch64`. Run `sha256sum --check --ignore-missing SHA256SUMS` in the download folder and confirm your archive reports `OK`. Extract the bundle, open the extracted folder and run `sudo sh start.sh --bundle` with Docker Engine running. This starts the included image without a build or a registry login. The automatic GitHub source downloads only contain code.

Alternatively, use the [GitHub Container Registry instructions](docs/releases.md) to pull a versioned image or an exact digest. Either approach uses the same localhost address and data volume as the source build.

## Start on your computer from source

From the project folder, run the local launcher. It uses Docker Compose when available and can also run on Docker Engine alone. On Linux, if Docker requires administrator access, use `sudo sh start.sh`.

~~~sh
sh start.sh
~~~

Open **[http://127.0.0.1:8080](http://127.0.0.1:8080)**. Keep using this exact address because the browser stores keys separately for each origin. This demo needs no environment file and only listens on your computer. To use two devices across networks, follow the [HTTPS guide](docs/hosting.md).

- To update an existing clone, run `git pull --ff-only origin main` and then `sh start.sh` again. The launcher rebuilds from local source. Refresh any open tabs and unlock again.
- Compose users can stop with `docker compose stop` and resume with `docker compose start`. For the Docker-only container, use `docker stop pairright-local` and `docker start pairright-local`.
- Both local modes use the named volume `pairright_identities`. Keep it to preserve the relay's authority and accounts. Avoid running two instances on the same volume.

## Your first transfer

Open two separate browser profiles on the same relay. A regular window and a private window work for a demo. Two normal tabs share keys and cookies. Create a different account in each profile. Select your username and save your encrypted backup before closing a private window.

1. **Recipient** → **Receive** → **Make me visible**. Other signed-in users on this relay can see your username for up to five minutes. You can stop visibility at any time.
2. **Sender** → **Send** → **Files**, **Media** or **Message**. Choose up to 10 non-empty files totaling 256 MiB, or type one message. Files over 4 MiB are encrypted and uploaded in separate parts, so a dropped connection only repeats one part. Use **Preview** to check a file locally or **×** to remove it. Select the recipient's username under **Available on this relay**.
3. **Recipient** → **Accept** or **Decline**. Accepting ends visibility and closes other outstanding requests. Requests expire within two minutes.
4. Compare the usernames and eight digits on both screens in person or on a trusted call. If they match, the sender ticks the box and selects **Approve and send**. Cancel if anything looks wrong.
5. **Recipient** → **Receive** → **Open and verify**. The browser verifies and decrypts the package and sends a signed receipt. Read the message, preview supported images, audio, video and text, or open a PDF in a new tab. Expand each file to see its SHA-256 fingerprint and download it. Only open files you expect.
6. **Sender** → **History** → **Sent** → **Check signed receipt**. Save the JSON receipt if needed. To reply, switch roles.

**Prefer to stay hidden?** The sender selects **Create pairing code**. The recipient opens **Receive**, scans the QR code or types all 12 characters, and selects **Join transfer** within ten minutes. The QR code also carries a commitment to the sender's keys, so the recipient's browser stops if a different account is behind it. Continue from step 4. Neither method requires a local network scan.

Keep the sender page open during pairing. Search **History** by username and filter by **Sent** or **Received**. Packages expire after 24 hours and may disappear sooner on key rotation or revocation. Save your downloads and receipts before then. Senders should keep the original files.

## Check your security

Open **Security** to repeat the real verification steps at any time. The page checks the relay authority, its X.509 certificate, the signed revocation list, your own certificates, their expiry, your key backup and every app file. It also lists the people you have paired with and the latest verification results. If the keys behind a familiar name change, PairRight warns you before you approve a transfer. These records stay in your browser.

Use the settings button in the header to choose a theme or language and to install the app. An installed or revisited app runs from files that were checked by digest, opens without a connection, and asks before switching to a new version.

## Key management

- Select your **@username** to see your signing fingerprint, expiry date and **Key history**. Download your public certificate as JSON, or as standard X.509 PEM for tools such as OpenSSL. Keep your encrypted key backup private.
- **Verify a public certificate** checks a PairRight JSON or X.509 certificate against this relay, its revocation list and its current status. The result identifies a relay account. To share a course certificate or other PDF, choose **Send → Files**. PairRight cannot establish whether a school issued a PDF.
- **Lock** signs out the current session. Use **Unlock** on the same browser to sign back in.
- **Restore a key backup** imports a .pairright file on another browser using the original relay and passphrase. The backup includes both private keys in encrypted form. Keep it private and store your passphrase separately. The relay cannot reset a lost passphrase.
- **Rotate keys** replaces both keys. Save any files and receipts first. The old certificate, backups and sessions stop working, and current transfers involving that identity are cleared. Download a new backup.
- **Revoke account** permanently disables that username and clears its transfers. The operator can revoke a lost identity using the CLI. See [operation and recovery](docs/hosting.md).

## Run with Python

Use Python 3.12 and a recent SQLite (3.35 or later). The browser loads readable source files, so running the app needs no frontend build. The following commands work in Bash and fish on Linux or macOS.

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m flask --app relay run --host 127.0.0.1 --port 8080
~~~

For Windows, run `py -3.12 -m venv .venv` and replace the Python path in the last two commands with `.venv\Scripts\python.exe`. The local Flask server is for development. The container uses Gunicorn.

## Checks and reference

~~~sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
node --test tests/client.test.js tests/interface.test.js
.venv/bin/python -m playwright install chromium
.venv/bin/python -m tests.browser
.venv/bin/python -m tests.browser_features
~~~

Use Node.js 24 for the Web Crypto tests. For the browser test you can set CHROME_PATH to the executable of an installed Chromium instead. No test accounts are added to your live database.

- [Cryptographic design, signed fields and trust boundaries](docs/protocol.md)
- [Verify or replace the served client](docs/verify-client.md)
- [Relay API](docs/api.md)
- [Test cases and demonstration](docs/testing.md)
- [Self-hosting and recovery](docs/hosting.md)
- [Security policy and private reporting](SECURITY.md)
- [Contributing and quality checks](CONTRIBUTING.md)
- [Release history](CHANGELOG.md)

## License and credits

MIT. This is a separate implementation. LocalSend inspired the idea of a simple send and receive interface. The browser uses Web Crypto, and the Python service uses Flask, cryptography, Gunicorn and SQLite. Tests use pytest, Node.js and Playwright. Caddy is optional.

The bundled typefaces are [Anek](https://github.com/EkType/Anek) by Ek Type for Latin and Devanagari, and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) for codes. Both use the SIL Open Font License 1.1. QR codes use [qr](https://github.com/paulmillr/qr) by Paul Miller under the MIT license. Their licenses are in [relay/static/vendor](relay/static/vendor).

AI assistance was used to develop the application, tests and documentation.
