# Relay API v1

The reference client is in relay/static/app.js. All application calls are same-origin JSON POST requests under /api with the X-PairRight header set to 1. A successful identity operation issues an HttpOnly SameSite=Strict session cookie. Pass the signed-in certificate ID in the actor field of authenticated calls. A different browser profile is required for each simultaneous account.

| Route | Body fields beyond actor | Result |
| --- | --- | --- |
| /root | none, public | Base64 SPKI of the relay authority, its X.509 certificate, the enrollment mode, the configured origin and the transfer limits |
| /challenge | name and optional wrap, public | One-use nonce, valid for 120 seconds. With wrap, also a secret encrypted to that RSA key |
| /identity | name, nonce, action and proofs, public | Certificate and one-hour session for create, unlock or rotate. Revoke clears the session. Status 202 with pending while an application waits for the operator |
| /logout | none | Clears the session cookie and session record |
| /status | id, nonce | Fresh signed confirmation for an active certificate |
| /key-history | none | Your certificate IDs, validity dates and lifecycle states, newest first |
| /visibility | enabled (boolean) | Opt in for up to five minutes or hide and clear pending requests. Returns until or null. |
| /request | recipient (certificate ID) | Request a transfer with a visible recipient. Returns id and expires. |
| /accept | id | Recipient accepts a pending request, closing visibility and other requests. Returns id and sender certificate. |
| /invite | none | Transfer ID, one-time code and expiry |
| /join | code | Claims one invitation and returns the ID and sender certificate |
| /list | none | Participant entries with encrypted byte_size, offers, certificates, available users and visible_until. Ciphertext is omitted. |
| /cancel | id | Either participant cancels a pending invitation or request |
| /send | id, recipient, iv, wrapped, ciphertext, signature | Sender finalizes a paired transfer of up to 25 MiB once. Relay computes and returns the ciphertext digest. |
| /begin | id, recipient, size | Reserves space for a transfer in parts. Returns chunk, parts and expires. Calling it again restarts the upload. |
| /part | binary body and headers | Stores one encrypted part and returns its digest. A repeated part replaces the earlier one. |
| /finish | id, recipient, iv, wrapped, signature | Checks the signature over the size and all part digests, then delivers the transfer |
| /open | id | Recipient fetches a package and sender certificate. A transfer in parts returns its size and part digests in place of ciphertext. |
| /fetch | id, position | Recipient fetches one encrypted part as binary |
| /receipt | id, receipt | Saves the first valid signed acknowledgement for this transfer |
| /usage | none | Your stored bytes, your quota, the transfer limit and whether the relay is nearly full |

For create and rotate supply sign, wrap, newProof and wrapProof, using a challenge that was requested with the same wrap value. Add token when the relay requires one. For unlock, rotate and revoke supply proof from the existing signing key. The relay never asks for a private key or a passphrase. See the [wire format](protocol.md) for the exact signed sequences.

Errors return an error string in a JSON object. Status 400 indicates malformed fields, 401 a missing or outdated session, 403 a rejected proof or policy, 404 an unavailable transfer, 409 a conflicting transition or quota, 413 an oversized body, 415 the wrong content type, 429 a rate limit, 503 a busy relay and 507 a full one. A failed proof consumes the matching challenge. Request a fresh one to retry.

For /part, send application/octet-stream with the headers X-PairRight, X-PairRight-Actor, X-PairRight-Transfer and X-PairRight-Part. The last one is the position, counted from zero.

GET / serves the app. GET /client-manifest.json lists its files and digests. GET /pki/authority.crt returns the authority certificate as PEM and GET /pki/authority.crl returns the revocation list as DER. GET /health is the process health endpoint. The browser polls /api/list every three seconds while the workspace is visible.
