# PairRight version 1

## Who can see what

The sender's browser encrypts a file or message before upload. Only the paired recipient's RSA private key can unwrap the AES key in the normal protocol. The relay does not receive user private keys, file names, messages, passphrases or the raw AES key. It handles ciphertext, public keys, account names, network addresses, transfer IDs, invitation claims, timing, sizes, status and receipts.

This design assumes the participants trust the client code they load, the issuing authority, the device and the people they identify during pairing. A compromised web host could change the JavaScript. A compromised authority could certify false keys. A stolen unlocked browser could authorize transfers. An encrypted package does not establish that the content is safe to open. Use a separate channel to check pairing digits and beware of unexpected files.

## Identities and certificate trust

Each participant generates two asymmetric key pairs locally. P-256 ECDSA with SHA-256 produces small authentication and transfer signatures. RSA-3072 OAEP with SHA-256 wraps a 256-bit content key. The two uses have separate keys. Export is needed during creation to make an encrypted backup. On unlock, private keys are imported as non-extractable Web Crypto keys for signing or unwrapping.

The app uses a small project-specific JSON certificate. It binds an account name and a random 128-bit serial to both public keys, the issue time and the expiry. This is a relay account identity. Registration does not verify a person's legal identity. There is no system-wide X.509 trust or browser root installation.

The relay generates a P-256 CA once. Its private key uses encrypted PKCS#8. The public key fingerprint is SHA-256 of SPKI DER. Check this externally on first use. The encrypted browser vault binds the root and username as additional authenticated data. A different root on subsequent logins stops unlock. The authority also signs fresh status responses. The app requires the correct certificate serial, valid authority proof, local validity window, active state and a signed reply to a fresh random 128-bit status nonce. Offline delivery verification fails closed if an online status response is unavailable.

The vault uses PBKDF2-HMAC-SHA-256 with 600,000 iterations and a random 16-byte salt to derive an AES-256-GCM key. A fresh 12-byte IV protects the local backup. A long unique passphrase is essential because an attacker with a backup can attempt guesses offline. Page scripts running on this origin can access browser storage. Protect the host, browser and backups accordingly.

Sign-in proves possession of the signing key using a random 256-bit challenge, consumed once within two minutes. Registration proves control of the new signing key and signs the selected encryption public key. It does not separately prove access to the RSA private key. Rotation requires proofs under the old and new signing keys and fresh public keys. Certificates last 90 days. The previous key may only authorize renewal or revocation during the next 30 days. Already revoked keys cannot do either. The intended policy is short-lived delivery. Rotation and revocation remove pending and sent transfers for that identity, invalidate sessions and preserve certificate history in the database. An old backup cannot unlock the rotated identity.

## Pairing and delivery

1. The relay generates a 128-bit transfer ID and 12 random characters from a 32-character alphabet. Only a hash of the invitation code is stored. A transactional claim associates one different authenticated account with the invitation. No content is uploaded at this stage.
2. Both browsers display the same eight decimal digits computed from the first 48 bits of SHA-256 of the compare frame modulo 100,000,000. Compare digits and usernames independently. A leaked code lets someone occupy the pairing slot. Cancel on mismatch. The comparison is a user step and the server cannot establish that a human performed it.
3. On approval, the browser checks the recipient's certificate and status again. It generates a new AES-256-GCM key and a 96-bit IV. It wraps the AES key for the recipient with RSA-OAEP and encrypts the content with a 128-bit authentication tag. AES handles large files efficiently. RSA-OAEP with these parameters can directly encrypt at most 318 bytes. Wrapping only the random 32-byte key keeps file size independent of that limit.
4. The sender signs the transfer context, IV, wrapped key and SHA-256 of ciphertext including its GCM tag. The server checks this signature before committing the package. The recipient checks certificate, context, digest and signature before unwrapping. GCM authenticates the content and bound IDs before release.
5. The receiver application signs a receipt only after successful verification, decryption and parsing. The sender verifies both signatures and checks current recipient status. A signed receipt proves that the recipient key acknowledged a particular encrypted package. A modified client could sign without opening, and a signature cannot prove a human read the content.

## Signed frames

Each frame is the UTF-8 encoding of a JSON array beginning with the string pairright/1 followed by the purpose string and fields in the table. No whitespace is inserted. Signed values use ASCII strings, integer epoch seconds or the nested comparison arrays specified below. Hex is lowercase. Binary values use standard padded base64. Public keys use SPKI DER. ECDSA signatures are 64 bytes with equally sized big-endian r and s. Python converts between this form and DER. The reference code is in relay/pki.py and relay/static/crypto.js.

| Purpose | Ordered fields | Use |
| --- | --- | --- |
| identity | id, name, start, end, sign, wrap | CA signature |
| active | id, nonce | CA status signature |
| account | root, action, name, nonce, new signing SPKI or empty string, new wrapping SPKI or empty string | User signature or signatures |
| vault | name, root | Local AES-GCM additional data |
| compare | transfer ID, [sender ID, sign, wrap], [recipient ID, sign, wrap] | Display comparison |
| content | transfer ID, sender ID, recipient ID | Transfer AES-GCM additional data |
| package | transfer ID, sender ID, recipient ID, iv, wrapped, digest | Sender signature |
| verified | transfer ID, sender ID, recipient ID, digest | Recipient signature |

Plaintext consists of a 4-byte unsigned big-endian metadata length, UTF-8 JSON metadata with type text or file and optional file name, and the raw bytes. Text is UTF-8. The UI accepts one file up to 25 MiB or a message up to 16,000 UTF-16 code units. The receiver limits metadata to 2,048 bytes and text to 64,000 bytes.

## Limits of the evidence

An exported JSON receipt contains the root, certificates and both signatures. The offline verifier checks the independently provided root fingerprint and the signed fields. It cannot establish the signing time, query revocations, or certify present validity. The relay's display times are unsigned. Exported receipts reveal account names, public keys and transfer evidence.

Static RSA key wrapping does not provide forward secrecy. Compromise of an older unwrapping key could expose matching retained ciphertext. No post-compromise security or protection against malicious client updates is claimed. A production design should separate the CA and status service, independently distribute a reviewed client, and provide an authenticated enrollment and recovery process.
