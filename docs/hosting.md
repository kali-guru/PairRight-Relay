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
4. Keep .env out of source control. Store an encrypted backup of the secret separately from the data volume. Replacing the password will prevent the relay from opening the existing authority key.

### Settings

| Name | Purpose |
| --- | --- |
| PAIRRIGHT_DATA | Directory for the SQLite database and encrypted CA. Defaults to data in Python and /data in Docker. |
| PAIRRIGHT_CA_PASSWORD | Secret of at least 32 bytes. The HTTPS example requires it. Without this setting the local demo writes a random unlock file beside the CA, so a complete copy of that directory can unlock it. |
| PAIRRIGHT_HTTPS | Set to 1 for HTTPS deployments to mark the session cookie Secure. TLS terminates at Caddy. |
| PAIRRIGHT_SWEEP | Set to 1 in the container to sweep expired transfers, sessions, requests, visibility entries, challenges and rate counters every minute. Other runs sweep during API traffic or via the purge command. |
| RELAY_DOMAIN | Public hostname for the Caddy example. |
| CHROME_PATH | Optional browser executable used only by the UI test. |

The relay runs as a non-root user with a read-only container filesystem. It writes persistent state to /data and uses a small temporary filesystem at /tmp. Docker supplies the same restrictions for source and release builds. The HTTPS configuration sends a one-year HSTS policy for the configured host. Use a dedicated hostname and maintain a valid TLS certificate for it.

This version uses one application worker, SQLite transactions and in-memory JSON encoding of each transfer. Base64 adds about one third to the network payload. Budget server and client memory for multiple copies. The server limits each sender to 100 retained packages, 128 MiB of ciphertext and five open invitations or requests in total. The demo rates requests by direct client address. A reverse proxy can cause multiple visitors to share a limit. These limits do not bound total disk use across registrations.

### Operator commands

For the local Docker-only launcher, replace `docker compose exec relay` with `docker exec pairright-local` in these commands. For Compose, use the appropriate Compose file for your installation. For the HTTPS version insert the same -f option as above after compose.

~~~sh
docker compose exec relay python -m flask --app relay fingerprint
docker compose exec relay python -m flask --app relay purge
~~~

To handle a lost or compromised key, verify the account owner through an independent process first. Only then run the following command, replacing the example username. Revocation is permanent and clears that account's active packages, invitations and receipts.

~~~sh
docker compose exec relay python -m flask --app relay revoke example_username
~~~

### Recovery

Stop writes before copying the entire data volume, including SQLite sidecar files and the original encrypted authority. Keep any separately supplied password available. Test a restore in an isolated environment with the same secret and compare the original root fingerprint. Check revocations against current records before serving traffic. Restoring an outdated snapshot can bring back old account states and sessions. Each participant also needs a current encrypted browser key backup and passphrase. The database alone cannot recover their private keys.

The relay removes expired rows. Downloads, backups, database journals and browser copies can outlive the transfer. The expiry time limits access. Secure erasure is not guaranteed.
