# Hosting and recovery

## Choose a deployment

For a one-computer demo, run `sh start.sh` or follow the Python steps in the README. The launcher supports Docker Engine without Compose. It does not configure public hosting. The default Docker project uses a dedicated volume and localhost port 8080. For a demonstration across networks, both participants need to reach the same HTTPS address. A mobile phone cannot connect to a laptop through the phone's own localhost.

The standalone HTTPS Compose file uses a different volume and authority. Choose your deployment **before** registering accounts. A backup from a different authority will fail the root check.

## HTTPS example

Use a host you control, a DNS hostname pointing at it, Docker with Compose, and inbound TCP 80 and 443 for Caddy. This example allows account registration. Restrict network access to your demo group. Do not expose the development server. Hosting, DNS, traffic and storage can incur costs.

1. From a fresh copy of the repository run the following setup once. Enter only the hostname when asked. It creates a private .env file with a random authority password and refuses to replace any existing file.

~~~sh
python3 configure.py
docker compose -f compose.https.yaml up -d --build --wait
docker compose -f compose.https.yaml ps
docker compose -f compose.https.yaml exec relay python -m flask --app relay fingerprint
~~~

2. Compare the fingerprint from the operator command against **Relay fingerprint** on both devices over a separate trusted channel.
3. Open your domain over HTTPS on both devices. Stop if a certificate warning appears. Try a short message between Wi-Fi and mobile data before trying larger files.
4. Decide who can enroll before you share the address. The section below describes the choices.
5. Keep .env out of source control. Store an encrypted backup of the secret separately from the data volume. Replacing the password will prevent the relay from opening the existing authority key.

### Settings

| Name | Purpose |
| --- | --- |
| PAIRRIGHT_DATA | Directory for the SQLite database and encrypted CA. Defaults to data in Python and /data in Docker. |
| PAIRRIGHT_CA_PASSWORD | Secret of at least 32 bytes. The HTTPS example requires it. Without this setting the local demo writes a random unlock file beside the CA, so a complete copy of that directory can unlock it. |
| PAIRRIGHT_HTTPS | Set to 1 for HTTPS deployments to mark the session cookie Secure. TLS terminates at Caddy. |
| PAIRRIGHT_SWEEP | Set to 1 in the container to sweep expired transfers, sessions, requests, visibility entries, challenges and rate counters every minute. Other runs sweep during API traffic or via the purge command. |
| PAIRRIGHT_ENROLLMENT | Who can create accounts. Use open (the default), token, approval or closed. See below. |
| PAIRRIGHT_ORIGIN | Public origin such as https://share.example.org. Used in QR codes and as the revocation list address in new certificates. The HTTPS example sets it. |
| PAIRRIGHT_PROXY | Set to 1 only when a trusted reverse proxy is the sole way to reach the relay. Rate limits then use the visitor's address. The HTTPS example sets it. |
| RELAY_DOMAIN | Public hostname for the Caddy example. |
| CHROME_PATH | Optional browser executable used only by the UI test. |

The relay runs as a non-root user with a read-only container filesystem. It writes persistent state to /data and uses a small temporary filesystem at /tmp. Docker supplies the same restrictions for source and release builds. The HTTPS configuration sends a one-year HSTS policy for the configured host. Use a dedicated hostname and maintain a valid TLS certificate for it.

### Limits

This version uses one application worker and SQLite transactions. Content over 4 MiB travels as separate binary parts, so neither side holds a whole large file in memory. The following settings bound one installation as a whole. Space is reserved before an upload starts and released when a transfer is delivered, canceled or expired.

| Name | Default | Bounds |
| --- | --- | --- |
| PAIRRIGHT_MAX_STORAGE_MB | 2048 | Encrypted content from all accounts together |
| PAIRRIGHT_ACCOUNT_STORAGE_MB | 512 | Encrypted content from one sender |
| PAIRRIGHT_MAX_TRANSFER_MB | 256 | One transfer, at most 1024 |
| PAIRRIGHT_MIN_FREE_MB | 256 | Free disk space that uploads never use |
| PAIRRIGHT_MAX_ACCOUNTS | 500 | Registered names, including retired ones, and waiting applications |
| PAIRRIGHT_MAX_TRANSFERS | 2000 | Open and delivered transfers and requests |
| PAIRRIGHT_MAX_UPLOADS | 3 | Upload requests read at the same time |

Each sender can also keep 100 delivered packages and five open invitations or requests, and each account keeps its ten newest sessions. The Compose files and the launcher limit the container to 768 MiB of memory, 128 processes and 30 MB of logs. The Compose files pass on the enrollment mode, both storage limits, the transfer limit and the account limit from the environment or .env. Add the others to the relay service if you need to change them.

### Choose who can enroll

Anyone who can reach an open relay can take a username. For a real group, set PAIRRIGHT_ENROLLMENT in .env and recreate the relay.

With **token**, create a single-use code for each person. The code is shown once and only its hash is stored. Reserve it for one username with `--name` and change its 24-hour lifetime with `--hours`.

~~~sh
docker compose exec relay python -m flask --app relay enroll-token --name river_01
~~~

With **approval**, a new user sees the fingerprint of their signing key. Ask them to read it to you on a call, then approve that exact key. The command refuses a fingerprint that does not match. Applications expire after seven days.

~~~sh
docker compose exec relay python -m flask --app relay applications
docker compose exec relay python -m flask --app relay approve river_01 --fingerprint "THE FINGERPRINT THEY READ OUT"
docker compose exec relay python -m flask --app relay reject river_01
~~~

With **closed**, existing accounts continue and nobody new can join.

### Operator commands

For the local Docker-only launcher, replace `docker compose exec relay` with `docker exec pairright-local` in these commands. For Compose, use the appropriate Compose file for your installation. For the HTTPS version insert the same -f option as above after compose.

~~~sh
docker compose exec relay python -m flask --app relay fingerprint
docker compose exec relay python -m flask --app relay purge
docker compose exec relay python -m flask --app relay usage
docker compose exec relay python -m flask --app relay identities
~~~

SQLite reuses the space of expired transfers but does not shrink the file. Add `--compact` to purge during a quiet period to return the space to the disk. It needs free space for a temporary copy.

To handle a lost or compromised key, verify the account owner through an independent process first. Only then run the following command, replacing the example username. Revocation is permanent, clears that account's active packages, invitations and receipts, and adds both of its certificates to the revocation list. Use `--reason` to record cessation_of_operation or superseded in place of the default key_compromise.

~~~sh
docker compose exec relay python -m flask --app relay revoke example_username
~~~

### Recovery

Stop writes before copying the entire data volume, including SQLite sidecar files, the original encrypted authority key and authority.crt. Keep any separately supplied password available. Test a restore in an isolated environment with the same secret and compare the original root fingerprint. Check revocations against current records before serving traffic. Restoring an outdated snapshot can bring back old account states and sessions. Each participant also needs a current encrypted browser key backup and passphrase. The database alone cannot recover their private keys.

The relay removes expired rows. Downloads, backups, database journals and browser copies can outlive the transfer. The expiry time limits access. Secure erasure is not guaranteed.
