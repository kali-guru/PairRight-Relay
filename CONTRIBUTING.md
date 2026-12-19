# Contributing to PairRight Relay

Work on a branch and open a pull request against main. Explain what changed, how you tested it, and any effect on the stored data, certificate lifecycle or wire format. Use the [security policy](SECURITY.md) for sensitive reports.

## Local checks

Use Python 3.12, Node.js 24 and a fresh virtual environment. From the repository root on Linux or macOS, run these commands.

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip check
.venv/bin/ruff check relay tests configure.py
.venv/bin/ruff format --check relay tests configure.py
.venv/bin/python -m coverage run --branch --source=relay -m pytest -q
.venv/bin/python -m coverage report --fail-under=90
node --test tests/client.test.js
.venv/bin/python -m playwright install chromium
.venv/bin/python -m tests.browser
~~~

Use disposable data for browser and recovery tests. Keep real credentials, private keys, local databases and personal files out of commits, logs and test fixtures.

## Review and release

- Add focused regression tests and update the relevant guide. Keep existing receipt and package formats readable or document the migration.
- Check the GitHub Actions results for **Security and quality checks** and **Container safeguards and persistence**. The server coverage threshold combines lines and branches. Browser and JavaScript tests run separately.
- Review dependency updates before merging. Keep workflow actions pinned to full commit IDs and grant write access only to the publishing jobs.
- Follow the [release guide](docs/releases.md) to publish a new version. Do not reuse an existing release tag.
