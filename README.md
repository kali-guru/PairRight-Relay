# PairRight Relay

A self-hosted web app for sending files and text across networks with end-to-end encryption. Both people can send and receive. A one-time code starts a pairing. The sender checks the account name and matching digits before the browser uploads anything from the selected file or message.

![An encrypted transfer between a laptop and a phone](relay/static/route.svg)

The browser generates the keys, signs transfers, encrypts content and verifies receipts. A small Flask and SQLite relay stores encrypted packages for up to 24 hours. The sender can download a receipt signed by the recipient's device.

**Use test data.** This is an educational implementation with a custom certificate format and online demo authority. It has not had an independent security audit. The relay serves the JavaScript and can see account names, routing, approximate sizes and timing. Read [the trust model](docs/protocol.md) before deploying.

## Start on your computer

With Docker Engine and the Docker Compose plugin installed, run these commands from the project folder. On Linux use the appropriate permissions for Docker on your system.

~~~sh
docker compose up -d --build --wait
docker compose ps
~~~

Open **[http://127.0.0.1:8080](http://127.0.0.1:8080)**. Use the same address on each visit because browser storage belongs to the exact origin. The default setup needs no environment file. It only listens on the local computer.

- Stop with `docker compose stop` and resume with `docker compose start`.
- Rebuild after a code update with `docker compose up -d --build --wait`.
- The named volume keeps certificates and relay state across restarts. Removing it destroys the local authority.
- For a second device on a different network, use the [HTTPS guide](docs/hosting.md). Both devices must reach the same relay URL.

## Your first transfer

1. Open two different browser profiles on the same relay. A regular window and a private window work for a short demo. Two normal tabs share keys and cookies.
2. Create two different accounts. Each person chooses a username and a long, unique passphrase. Click your **@username** and **Save encrypted key backup**. Private windows lose local data when closed.
3. In the first profile choose **File** or **Message**. Pick a photo, short video or document up to 25 MiB, or type a message. Select **Create pairing code**.
4. Share the 12-character code privately. In the second profile enter the code in **Receive** and choose **Join transfer** within ten minutes.
5. Compare the eight digits on both screens in person or on a trusted call. Check the username too. If either is wrong, cancel and make a new invitation. When both match, tick the box and choose **Approve and send**.
6. The recipient opens **Inbox → Open & verify**. The app checks the signature, decrypts locally and sends a signed receipt. Read the message or download the file. Supported pictures and videos also show a preview.
7. The sender opens **Sent → Check signed receipt** and can save a JSON copy. To reply, switch roles and create a new pairing code.

Keep the sender page open during pairing. Once sent, the recipient can reopen the package until it expires. The sender should keep the original. There is no plaintext sent-file archive.

## Key management

- **Lock** signs out the current session. Use **Unlock** on the same browser to sign back in.
- **Restore a key backup** imports a .pairright file on another browser using the original relay and passphrase. The backup includes both private keys in encrypted form. Keep it private and store your passphrase separately. The relay cannot reset a lost passphrase.
- **Rotate keys** replaces both keys. Save any files and receipts first. The old certificate, backups and sessions stop working, and current transfers involving that identity are cleared. Download a new backup.
- **Revoke account** permanently disables that username and clears its transfers. The operator can revoke a lost identity using the CLI. See [operation and recovery](docs/hosting.md).

## Run with Python

Use Python 3.12 and a recent SQLite (3.35 or later). No frontend build is required. The following commands work in Bash and fish on Linux or macOS.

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
node --test tests/client.test.js
.venv/bin/python -m playwright install chromium
.venv/bin/python -m tests.browser
~~~

Use Node.js 24 for the Web Crypto tests. For the browser test you can set CHROME_PATH to the executable of an installed Chromium instead. No test accounts are added to your live database.

- [Cryptographic design, signed fields and trust boundaries](docs/protocol.md)
- [Relay API](docs/api.md)
- [Test cases and demonstration](docs/testing.md)
- [Self-hosting and recovery](docs/hosting.md)

## License and credits

MIT. This is a separate implementation. LocalSend inspired the idea of a simple send and receive interface. The browser uses Web Crypto, and the Python service uses Flask, cryptography, Gunicorn and SQLite. Tests use pytest, Node.js and Playwright. Caddy is optional. AI assistance was used to develop the application, tests and documentation.
