# PairRight version 1

## Who can see what

The sender's browser encrypts a file or message before upload. Only the paired recipient's RSA private key can unwrap the AES key in the normal protocol. The relay does not receive user private keys, file names, messages, passphrases or the raw AES key. It handles ciphertext, public keys, account names, network addresses, transfer IDs, invitation claims, timing, sizes, status and receipts.

This design assumes the participants trust the client code they run, the issuing authority, the device and the people they identify during pairing. A compromised web host could change the JavaScript. The [client guide](verify-client.md) explains how to detect that or avoid it. A compromised authority could certify false keys. A stolen unlocked browser could authorize transfers. An encrypted package does not establish that the content is safe to open. Use a separate channel to check pairing digits and beware of unexpected files.

## Identities and certificate trust

Each participant generates two asymmetric key pairs locally. P-256 ECDSA with SHA-256 produces small authentication and transfer signatures. RSA-3072 OAEP with SHA-256 wraps a 256-bit content key. The two uses have separate keys. Export is needed during creation to make an encrypted backup. On unlock, private keys are imported as non-extractable Web Crypto keys for signing or unwrapping.

The relay issues two standard X.509 v3 certificates for each account, one per key, together with a compact JSON record that covers both keys in one signature. All three carry the same name, keys, serial and validity. The app rejects an account unless they agree. The JSON record is what receipts embed, so receipts from earlier versions stay verifiable. This is a relay account identity. Registration does not verify a person's legal identity. Nothing is installed in a system or browser trust store.

| X.509 field | Signing certificate | Encryption certificate |
| --- | --- | --- |
| Public key | P-256 | RSA-3072 |
| Serial | The 128-bit account serial | The same value with bit 128 set |
| Key usage (critical) | digitalSignature, contentCommitment | keyEncipherment |
| Subject and SAN | CN=name and URI urn:pairright:account:name | The same |
| Basic constraints (critical) | Not a CA | Not a CA |

The authority certificate is self-signed for ten years with keyCertSign and cRLSign and a path length of zero. All signatures use ECDSA with SHA-256. The same root key also signs the JSON frames below. A frame always starts with the byte `[` and a certificate body with 0x30, so a signature for one can never pass as the other. The browser parses certificates with a small strict DER reader that rejects unknown critical extensions. Accounts from earlier versions receive their X.509 pair during the upgrade without any change to their keys.

`/pki/authority.crl` is a signed revocation list of retired and revoked certificates. It is valid for 24 hours, and an entry stays for 30 days after its certificate expires. The live status reply remains the check that gates every transfer. The list serves the Security page, imported certificates and standard tools. For example, after comparing the root fingerprint, OpenSSL can check an exported file.

~~~sh
curl -o ca.crt https://share.example.org/pki/authority.crt
curl -o crl.der https://share.example.org/pki/authority.crl
openssl verify -x509_strict -crl_check -CRLfile crl.der -CAfile ca.crt river_01-x509.pem
~~~

The relay generates a P-256 CA once. Its private key uses encrypted PKCS#8. The public key fingerprint is SHA-256 of SPKI DER. Check this externally on first use. The encrypted browser vault binds the root and username as additional authenticated data. A different root on subsequent logins stops unlock. The authority also signs fresh status responses. The app requires the correct certificate serial, valid authority proof, local validity window, active state and a signed reply to a fresh random 128-bit status nonce. Offline delivery verification fails closed if an online status response is unavailable.

The vault uses PBKDF2-HMAC-SHA-256 with 600,000 iterations and a random 16-byte salt to derive an AES-256-GCM key. A fresh 12-byte IV protects the local backup. A long unique passphrase is essential because an attacker with a backup can attempt guesses offline. Page scripts running on this origin can access browser storage. Protect the host, browser and backups accordingly.

Sign-in proves possession of the signing key using a random 256-bit challenge, consumed once within two minutes. Registration and rotation prove control of both new keys. The signing key signs the account message, which names the encryption key. The relay also encrypts a random 256-bit secret to the new RSA key, and the browser must return an HMAC-SHA-256 of the same account message under that secret. A challenge issued for one RSA key cannot enroll another. The operator can require a single-use token or approve each key by its fingerprint. Rotation requires proofs under the old and new signing keys and fresh public keys. Certificates last 90 days. The previous key may only authorize renewal or revocation during the next 30 days. Already revoked keys cannot do either. The intended policy is short-lived delivery. Rotation and revocation remove pending and sent transfers for that identity, invalidate sessions and preserve certificate history in the database. An old backup cannot unlock the rotated identity.

## Remembered keys

Each browser remembers a commitment to the keys behind every name it has completed a transfer with. If a later certificate for that name has different keys, both the pairing screen and the Security page say so. A valid rotation looks the same as a dishonest authority that certifies a second key, so the app asks the person to check by phone. Only a sender who compares the digits again replaces the remembered keys. The relay's own root is pinned on first use in the same way. These records live in browser storage and protect from the second contact onwards.

## Visibility and consent

Accounts start hidden. Signed-in users can opt in to a list of up to 100 visible accounts on this relay. The list exposes their usernames and certificate IDs to other signed-in users for up to five minutes. There is no automatic LAN discovery. Visibility ends on sign-out of the enabling session, expiry, manual hiding, accepting a request or joining by code. Closing a tab alone can leave the listing active until expiry.

A sender can request a visible recipient using a random transfer ID. The relay stores only request metadata at this stage. The recipient sees the requesting account and can decline. An unanswered request expires after at most two minutes, when visibility ends or when the sending session ends. Each recipient can have at most five unanswered requests and one accepted incoming pairing at a time. Acceptance creates a ten-minute pairing, closes all other requests to the recipient and continues at step 2 below. Acceptance alone cannot deliver a file.

## Pairing and delivery

1. The relay generates a 128-bit transfer ID and 12 random characters from a 32-character alphabet. Only a hash of the invitation code is stored. A transactional claim associates one different authenticated account with the invitation. No content is uploaded at this stage.
2. Both browsers display the same eight decimal digits computed from the first 48 bits of SHA-256 of the compare frame modulo 100,000,000. Compare digits and usernames independently. A leaked code lets someone occupy the pairing slot. Cancel on mismatch. The comparison is a user step and the server cannot establish that a human performed it.
A sender's QR code holds the app address with `#pair=CODE&from=MARK`. Browsers do not send the part after # to a server. The mark is the first 128 bits of SHA-256 of the mark frame, which binds the root, serial and both public keys of the sender. A recipient who scans the code cancels automatically if the sender's certificate does not match. The sender still compares the digits, because the code does not identify the recipient.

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
| part | transfer ID, sender ID, recipient ID, position, part count | AES-GCM additional data for one part |
| parts | part size, plaintext size, [digest of each part] | Hashed to form the digest of a transfer in parts |
| mark | root, id, sign, wrap | Key commitment in QR codes and remembered keys |

## Transfers in parts

A plaintext of up to 4 MiB is one package as described above. Longer content uses the same plaintext layout, split into parts of 4 MiB. One fresh AES-256-GCM key is wrapped once for the recipient. The package IV holds 64 random bits followed by 32 zero bits, and the last four bytes become the big-endian position of each part. The key is never used for another transfer, so no IV repeats. The additional data binds the position and the total count. Parts cannot be reordered, repeated, dropped or moved to another transfer.

The relay hashes each stored part. The sender signs the usual package frame, where the digest is SHA-256 of the parts frame. The recipient checks that signature first, then the digest and GCM tag of every part, and releases content only after the last one. Receipts have the same format for both kinds.

## Plaintext layout

Plaintext starts with a 4-byte unsigned big-endian metadata length, then up to 2,048 bytes of UTF-8 JSON metadata, then the content bytes. A message uses `{"type":"text"}` with UTF-8 content. A single file retains the original `{"type":"file","name":"photo.jpg"}` format. For two to ten files, the metadata uses `{"type":"files","files":[{"name":"a.txt","size":3},{"name":"b.txt","size":7}]}`. File bytes follow in selection order. The receiver checks that all sizes are positive safe integers and exactly account for the payload. Filenames and sizes in the header are encrypted together with the bytes. One signature and one receipt cover the entire package.

The relay limits files to 256 MiB combined by default, the client accepts at most 1 GiB, and the UI limits messages to 16,000 UTF-16 code units. The receiver limits messages to 64,000 bytes. Each original-file fingerprint is computed locally after decryption. The signed receipt refers to the ciphertext digest. A recipient viewing a file should still evaluate whether they trust its source.

## Limits of the evidence

An exported JSON receipt contains the root, certificates and both signatures. The offline verifier checks the independently provided root fingerprint and the signed fields. It cannot establish the signing time, query revocations, or certify present validity. The relay's display times are unsigned. Exported receipts reveal account names, public keys and transfer evidence.

Static RSA key wrapping does not provide forward secrecy. Compromise of an older unwrapping key could expose matching retained ciphertext. No post-compromise security or protection against malicious client updates is claimed. A production design should separate the CA and status service, have the client reviewed independently, and provide a recovery process.
