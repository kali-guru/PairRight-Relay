# Relay API v1

The reference client is in relay/static/app.js. All application calls are same-origin JSON POST requests under /api with the X-PairRight header set to 1. A successful identity operation issues an HttpOnly SameSite=Strict session cookie. Pass the signed-in certificate ID in the actor field of authenticated calls. A different browser profile is required for each simultaneous account.

| Route | Body fields beyond actor | Result |
| --- | --- | --- |
| /root | none, public | Base64 SPKI of the relay authority |
| /challenge | name, public | One-use nonce, valid for 120 seconds |
| /identity | name, nonce, action and proofs, public | Certificate and one-hour session for create, unlock or rotate. Revoke clears the session. |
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
| /send | id, recipient, iv, wrapped, ciphertext, signature | Sender finalizes the paired transfer once. Relay computes and returns the ciphertext digest. |
| /open | id | Recipient fetches a package and sender certificate |
| /receipt | id, receipt | Saves the first valid signed acknowledgement for this transfer |

For create and rotate supply sign, wrap and newProof. For unlock, rotate and revoke supply proof from the existing signing key. The relay never asks for a private key or a passphrase. See the [wire format](protocol.md) for the exact signed sequences.

Errors return an error string in a JSON object. Status 400 indicates malformed fields, 401 a missing or outdated session, 403 a rejected proof or policy, 404 an unavailable transfer, 409 a conflicting transition or quota, 413 an oversized body, 415 the wrong content type and 429 a rate limit. A failed proof consumes the matching challenge. Request a fresh one to retry.

GET / serves the app. GET /health is the process health endpoint. The browser polls /api/list every three seconds while the workspace is visible.
