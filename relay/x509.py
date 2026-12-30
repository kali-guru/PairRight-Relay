"""Standard X.509 v3 certificates and a CRL for the same keys and names as the relay records."""

import base64
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.x509.oid import NameOID

from .pki import decode, encode, now, public, spki

NAMESPACE = "urn:pairright:account:"
AUTHORITY = x509.Name(
    [x509.NameAttribute(NameOID.COMMON_NAME, "PairRight Relay Authority")]
)
REASONS = {
    "superseded": x509.ReasonFlags.superseded,
    "key_compromise": x509.ReasonFlags.key_compromise,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
}
CRL_LIFETIME = 24 * 3600


def moment(stamp):
    return datetime.fromtimestamp(stamp, UTC)


def serials(identity):
    """The signing certificate reuses the 128-bit account serial. The encryption
    certificate sets one bit above it, so the two can never collide."""
    value = int(identity, 16)
    return value or 1 << 129, value | 1 << 128


def key_usage(**allowed):
    names = [
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
        "encipher_only",
        "decipher_only",
    ]
    return x509.KeyUsage(**{name: allowed.get(name, False) for name in names})


def create_authority(root):
    start = moment(now())
    key = root.public_key()
    return (
        x509.CertificateBuilder()
        .subject_name(AUTHORITY)
        .issuer_name(AUTHORITY)
        .public_key(key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
        .sign(root, hashes.SHA256())
    )


def load_authority(folder, root):
    """Keep one stable root certificate beside the encrypted key."""
    path = folder / "authority.crt"
    if not path.exists():
        with path.open("xb") as out:
            out.write(create_authority(root).public_bytes(ser.Encoding.PEM))
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    if spki(cert.public_key()) != spki(root.public_key()):
        raise RuntimeError("The authority certificate and root key do not match.")
    return cert


def issue_pair(root, record, origin=None):
    """Certify both public keys of one account record. Returns base64 DER fields."""
    result = {}
    identifiers = serials(record["id"])
    for field, wrap, serial, usage in (
        (
            "x509_sign",
            False,
            identifiers[0],
            key_usage(digital_signature=True, content_commitment=True),
        ),
        ("x509_wrap", True, identifiers[1], key_usage(key_encipherment=True)),
    ):
        key = public(record["wrap" if wrap else "sign"], wrap=wrap)
        builder = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, record["name"])])
            )
            .issuer_name(AUTHORITY)
            .public_key(key)
            .serial_number(serial)
            .not_valid_before(moment(record["start"]))
            .not_valid_after(moment(record["end"]))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(usage, critical=True)
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(NAMESPACE + record["name"])]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()),
                critical=False,
            )
        )
        if origin:
            point = x509.UniformResourceIdentifier(origin + "/pki/authority.crl")
            builder = builder.add_extension(
                x509.CRLDistributionPoints(
                    [x509.DistributionPoint([point], None, None, None)]
                ),
                critical=False,
            )
        cert = builder.sign(root, hashes.SHA256())
        result[field] = encode(cert.public_bytes(ser.Encoding.DER))
    return result


def revocation_list(root, rows):
    """Sign a CRL for retired and revoked records. Rows need id, ended and reason."""
    stamp = now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(AUTHORITY)
        .last_update(moment(stamp))
        .next_update(moment(stamp + CRL_LIFETIME))
        .add_extension(x509.CRLNumber(stamp), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()),
            critical=False,
        )
    )
    for row in rows:
        for serial in serials(row["id"]):
            entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(moment(row["ended"] or stamp))
            )
            if row["reason"] in REASONS:
                entry = entry.add_extension(
                    x509.CRLReason(REASONS[row["reason"]]), critical=False
                )
            builder = builder.add_revoked_certificate(entry.build())
    return builder.sign(root, hashes.SHA256()).public_bytes(ser.Encoding.DER)


def pem(der, label="CERTIFICATE"):
    body = base64.encodebytes(decode(der, maximum=4096)).decode().replace("\n", "")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----", ""])
