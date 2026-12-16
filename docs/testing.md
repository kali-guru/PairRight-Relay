# Demonstration and test guide

Use fresh test accounts and synthetic files. A local two-profile run proves the browser workflow. Only a separate Wi-Fi and mobile-data run against the same reachable HTTPS host demonstrates live cross-network delivery.

## Automated checks

Install the development dependencies and run the checks in the README. Each Python test uses temporary SQLite data and test-only keys. The Node tests import the same crypto module as the browser. The browser script starts its own local service and uses isolated profiles at desktop and phone widths.

| Test | Expected observation | What it checks |
| --- | --- | --- |
| Browser exchange | A Unicode message arrives and a document returns with identical bytes | Both users can send and receive |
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
| Storage restart | Root stays stable. Missing authority produces a startup error | No silent replacement of the trust anchor |

For a focused demonstration, run these checks.

~~~sh
.venv/bin/python -m pytest -v tests/test_relay.py -k 'modified or revocation or certificate_authority or incorrect_identity or no_data'
node --test tests/client.test.js
~~~

## Live walkthrough

1. Confirm the relay fingerprint on both devices. Use two different profiles named Alice and Bob. Register their usernames in lowercase. Make a third disposable test account for the unexpected recipient demonstration.
2. Send a short message. Point out the matching digits, approval step, recipient verification and signed receipt. Download the receipt. Reverse roles and send a photo. Open the photo after decryption.
3. Start a fresh pairing using sample content. Have the third test account join instead of Bob. Show the unexpected name. Cancel without approving and confirm that the item disappears from both lists.
4. Save anything needed from the test accounts. Rotate a disposable identity and confirm its old backup no longer signs in. Revoke a disposable identity and show that it can no longer sign in.
5. Run the automated checks above to show rejection of changed content, signatures and untrusted certificates. Record the actual results and limitations of your own run.

## Verify an exported receipt

Obtain the trusted root fingerprint from the operator through a separate channel. Use the real path to the exported JSON file and the full fingerprint instead of the example arguments.

~~~sh
.venv/bin/python -m relay.receipt receipt-example.json --root YOUR_TRUSTED_SHA256
~~~

Success prints both account names and the ciphertext digest. Incorrect signatures or a different root give a nonzero exit status. The offline check makes no live certificate-status or timestamp claim.
