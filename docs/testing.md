# Demonstration and test guide

Use fresh test accounts and synthetic files. A local two-profile run proves the browser workflow. Only a separate Wi-Fi and mobile-data run against the same reachable HTTPS host demonstrates live cross-network delivery.

## Automated checks

Install the development dependencies and run the checks in the README. Each Python test uses temporary SQLite data and test-only keys. The Node tests import the same crypto module as the browser. Both browser scripts start their own local service and use isolated profiles at desktop and phone widths.

| Test | Expected observation | What it checks |
| --- | --- | --- |
| Browser exchange | A Unicode message arrives by code. A PDF and text file return together with identical bytes after a decline and a fresh request | Both users can send and receive |
| Discovery | A hidden recipient cannot be selected. Only the target can accept. Hiding, session end and timeouts remove pending requests | Consent and visibility lifetime |
| Bundle validation | Excess files, inconsistent lengths and trailing bytes are rejected | No partial delivery of malformed bundles |
| Certificate tools | A PDF gets a file-type hint. The exported PairRight JSON verifies and the old key appears as retired after rotation | Separating account identity from document content |
| Database upgrade | An existing pairing survives additive schema setup with the original authority | Existing local data can still be used |
| Browser storage check | Sample message, file bytes, file name, passphrase and full invitation code are absent from the serialized database | These test values were kept out of the relay database |
| Backup and restore | A new profile can open the pending file after local restore | Encrypted key portability |
| Modified package | Changing ciphertext, IV, wrapped key or signature prevents release | Sender authorization covers the encrypted package and context |
| Wrong RSA private key | Web Crypto rejects unwrapping | Recipient binding |
| Changed certificate or unrelated CA | Certificate verification fails | Authority and identity binding |
| Expired, retired or revoked certificate | Sign-in or live verification fails | Lifecycle enforcement and restricted renewal window |
| Wrong sign-in proof and reuse | Rejected proof consumes the nonce | Impersonation and replay resistance |
| Concurrent claim | Exactly one receiver claims the code | Atomic one-time pairing |
| Forwarded invitation | The unexpected account receives no content before approval | Sender can stop an unintended transfer |
| Receipt change or wrong signing key | Online or offline check fails | Acknowledgement is bound to recipient and ciphertext |
| X.509 chain | OpenSSL accepts both certificates in strict mode and rejects them after revocation. The browser rejects changed bytes, wrong usage, CA flags and unknown critical extensions | Standard certificates and a strict reader |
| Key possession | Enrollment fails without the RSA private key or with a challenge for another key | Both keys belong to the applicant |
| Enrollment modes | Tokens work once and only for their name. Approval needs the exact fingerprint | Operator control |
| Changed keys | A familiar name with new keys causes a warning, and a scanned code with other keys cancels the pairing | Trust on first use |
| Parts | Reordered, repeated, missing or changed parts are rejected. An 8 MiB file returns with the same digest | Authenticated chunked encryption |
| Limits | A full account, a full relay, low disk space and too many accounts or uploads are refused before storage | Bounded resources |
| Changed client | A modified script does not run on a first visit or in an installed app. The verifier reports it | Independent client checks |
| Translation | Every visible string and relay message has a Nepali entry with the same values | Language coverage |
| Storage restart | Root stays stable. Missing authority produces a startup error | No silent replacement of the trust anchor |

For a focused demonstration, run these checks.

~~~sh
.venv/bin/python -m pytest -v tests/test_relay.py -k 'modified or revocation or certificate_authority or incorrect_identity or no_data'
node --test tests/client.test.js
~~~

## Live walkthrough

1. Confirm the relay fingerprint on both devices. Use two different profiles named Alice and Bob. Register their usernames in lowercase. Make a third disposable test account for the unexpected recipient demonstration.
2. Send a short message. Point out the matching digits, approval step, recipient verification and signed receipt. Download the receipt. Reverse roles. On Receive, choose Make me visible. Request a transfer from the other profile. Decline once, try again, then accept and compare the digits. Send a photo and a text file together. Open both after decryption.
3. Start a fresh pairing using sample content. Have the third test account join instead of Bob. Show the unexpected name. Cancel without approving and confirm that the item disappears from both lists.
4. Save anything needed from the test accounts. Rotate a disposable identity and confirm its old backup no longer signs in. Revoke a disposable identity and show that it can no longer sign in.
5. Run the automated checks above to show rejection of changed content, signatures and untrusted certificates. Record the actual results and limitations of your own run.

## Verify an exported receipt

Obtain the trusted root fingerprint from the operator through a separate channel. Use the real path to the exported JSON file and the full fingerprint instead of the example arguments.

~~~sh
.venv/bin/python -m relay.receipt receipt-example.json --root YOUR_TRUSTED_SHA256
~~~

Success prints both account names and the ciphertext digest. Incorrect signatures or a different root give a nonzero exit status. The offline check makes no live certificate-status or timestamp claim.
