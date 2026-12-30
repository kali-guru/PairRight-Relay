"""Standard certificates, revocation lists and the enrollment policy."""

import shutil
import subprocess

import pytest
from cryptography import x509 as cx
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from relay import connect, create_app, pki, x509
from relay.pki import decode, digest, encode, spki

from .conftest import Client, private_wrapping, signing


def load(value):
    return cx.load_der_x509_certificate(decode(value, maximum=4096))


def crl(app):
    response = app.test_client().get("/pki/authority.crl")
    assert response.mimetype == "application/pkix-crl"
    return cx.load_der_x509_crl(response.data)


def usage(cert):
    return cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value


def test_certificate_pair_matches_account(app, users):
    alice, _, _ = users
    pem = app.test_client().get("/pki/authority.crt")
    root = cx.load_pem_x509_certificate(pem.data)
    root.verify_directly_issued_by(root)
    assert spki(root.public_key()) == alice.root
    assert usage(root).key_cert_sign and usage(root).crl_sign
    signer, wrapper = load(alice.cert["x509_sign"]), load(alice.cert["x509_wrap"])
    for cert, key in ((signer, "sign"), (wrapper, "wrap")):
        cert.verify_directly_issued_by(root)
        assert spki(cert.public_key()) == alice.cert[key]
        name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        assert name == "alice"
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        assert san[0].value == "urn:pairright:account:alice"
        assert int(cert.not_valid_after_utc.timestamp()) == alice.cert["end"]
        basic = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
        assert basic.critical and not basic.value.ca
    assert signer.serial_number == int(alice.id, 16)
    assert wrapper.serial_number != signer.serial_number
    assert usage(signer).digital_signature and not usage(signer).key_encipherment
    assert usage(wrapper).key_encipherment and not usage(wrapper).digital_signature


@pytest.mark.skipif(not shutil.which("openssl"), reason="OpenSSL is not installed")
def test_openssl_accepts_chain_and_rejects_revoked(app, users, tmp_path):
    alice, bob, _ = users
    bob.post("identity", **bob.identity("revoke"))
    client = app.test_client()
    (tmp_path / "ca.crt").write_bytes(client.get("/pki/authority.crt").data)
    (tmp_path / "crl.der").write_bytes(client.get("/pki/authority.crl").data)
    results = {}
    for user in (alice, bob):
        for field in ("x509_sign", "x509_wrap"):
            path = tmp_path / f"{user.name}-{field}.pem"
            path.write_text(x509.pem(user.cert[field]))
            command = [
                "openssl",
                "verify",
                "-x509_strict",
                "-crl_check",
                "-CRLfile",
                "crl.der",
                "-CAfile",
                "ca.crt",
            ]
            results[path.stem] = subprocess.run(
                [*command, path],
                cwd=tmp_path,
                capture_output=True,
                text=True,
                check=False,
            )
    for field in ("x509_sign", "x509_wrap"):
        assert results["alice-" + field].returncode == 0, results["alice-" + field]
        assert "revoked" in results["bob-" + field].stderr


def test_revocation_list_reasons(app, users):
    alice, bob, eve = users
    assert len(crl(app)) == 0
    alice.post("identity", **alice.identity("rotate", signing(), "after"))
    app.test_cli_runner().invoke(args=["revoke", "bob"])
    eve.post("identity", **eve.identity("revoke"))
    listed = crl(app)
    assert listed.is_signature_valid(app.config["ROOT"].public_key())
    assert listed.next_update_utc > listed.last_update_utc
    for user, reason in (
        (alice, "superseded"),
        (bob, "key_compromise"),
        (eve, "cessation_of_operation"),
    ):
        for serial in x509.serials(user.id):
            entry = listed.get_revoked_certificate_by_serial_number(serial)
            assert (
                entry.extensions.get_extension_for_class(cx.CRLReason).value.reason
                == cx.ReasonFlags[reason]
            )


def test_authority_certificate_is_stable_and_bound_to_key(app, tmp_path):
    path = tmp_path / "authority.crt"
    original = path.read_bytes()
    assert create_app(tmp_path).config["AUTHORITY"] == app.config["AUTHORITY"]
    assert path.read_bytes() == original
    other = x509.create_authority(ec.generate_private_key(ec.SECP256R1()))
    path.write_bytes(other.public_bytes(pki.ser.Encoding.PEM))
    with pytest.raises(RuntimeError, match="do not match"):
        create_app(tmp_path)


def test_crl_location_only_with_configured_origin(tmp_path, monkeypatch):
    monkeypatch.delenv("PAIRRIGHT_CA_PASSWORD", raising=False)
    monkeypatch.setenv("PAIRRIGHT_ORIGIN", "https://share.example.org")
    user = Client(create_app(tmp_path), "alice")
    points = (
        load(user.cert["x509_sign"])
        .extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS)
        .value
    )
    url = points[0].full_name[0].value
    assert url == "https://share.example.org/pki/authority.crl"
    monkeypatch.setenv("PAIRRIGHT_ORIGIN", "https://share.example.org/path")
    with pytest.raises(RuntimeError, match="PAIRRIGHT_ORIGIN"):
        create_app(tmp_path)


def test_enrollment_requires_decryption_key(app, users):
    alice, _, _ = users
    # Claim a public encryption key without holding its private key.
    mallory = Client.__new__(Client)
    mallory.http, mallory.name, mallory.id = app.test_client(), "mallory", None
    mallory.key, mallory.root = signing(), alice.root
    private_wrapping("mallory")
    good = mallory.identity("create", mallory.key)
    mallory.post("identity", 403, **{**good, "wrapProof": encode(bytes(32))})
    good = mallory.identity("create", mallory.key)
    mallory.post("identity", 400, **{**good, "wrapProof": None})
    # A challenge for one key does not enroll another.
    other = mallory.identity("create", mallory.key)
    nonce = mallory.post("challenge", name="mallory")["nonce"]
    mallory.post("identity", 403, **{**other, "nonce": nonce})
    assert not alice.post("list")["available"]


def restarted(folder, monkeypatch, mode):
    monkeypatch.setenv("PAIRRIGHT_ENROLLMENT", mode)
    return create_app(folder)


def test_token_enrollment(app, tmp_path, monkeypatch):
    server = restarted(tmp_path, monkeypatch, "token")
    run = server.test_cli_runner().invoke
    assert Client(server, "alice").response.status_code == 403
    token = run(args=["enroll-token"]).output.strip()
    assert Client(server, "alice", token="WRONG-" + token[6:]).id is None
    assert Client(server, "alice", token=" " + token.lower()).id
    assert Client(server, "bob", token=token).id is None
    named = run(args=["enroll-token", "--name", "carol"]).output.strip()
    assert Client(server, "bob", token=named).id is None
    assert Client(server, "carol", token=named).id
    with connect(server.config["DATABASE"]) as db:
        assert db.execute("SELECT count(*) FROM tokens").fetchone()[0] == 0


def test_operator_approval(app, tmp_path, monkeypatch):
    server = restarted(tmp_path, monkeypatch, "approval")
    run = server.test_cli_runner().invoke
    assert "No applications" in run(args=["applications"]).output
    alice = Client(server, "alice")
    assert alice.response.status_code == 202 and alice.id is None
    assert alice.response.get_json() == {"pending": True}
    alice.post("identity", 202, **alice.identity("create", alice.key))
    alice.post("identity", 202, **alice.identity("unlock"))
    assert Client(server, "alice").response.status_code == 409
    mark = digest(decode(spki(alice.key.public_key())))
    assert mark in run(args=["applications"]).output
    wrong = run(args=["approve", "alice", "--fingerprint", "0" * 64])
    assert wrong.exit_code == 1 and "does not match" in wrong.output
    alice.post("identity", 202, **alice.identity("unlock"))
    spaced = " ".join(mark[i : i + 4] for i in range(0, 64, 4)).upper()
    assert run(args=["approve", "alice", "--fingerprint", spaced]).exit_code == 0
    cert = alice.post("identity", **alice.identity("unlock"))["cert"]
    assert cert["sign"] == spki(alice.key.public_key()) and cert["x509_wrap"]
    assert mark in run(args=["identities"]).output
    Client(server, "bob")
    assert run(args=["reject", "bob"]).exit_code == 0
    assert run(args=["reject", "bob"]).exit_code == 1
    assert run(args=["approve", "bob", "--fingerprint", mark]).exit_code == 1


def test_closed_enrollment_keeps_existing_accounts(app, users, tmp_path, monkeypatch):
    alice, _, _ = users
    server = restarted(tmp_path, monkeypatch, "closed")
    assert Client(server, "late").response.status_code == 403
    alice.http = server.test_client()
    assert alice.post("identity", **alice.identity("unlock"))["cert"] == alice.cert
    assert alice.post("root")["enrollment"] == "closed"
    monkeypatch.setenv("PAIRRIGHT_ENROLLMENT", "anyone")
    with pytest.raises(RuntimeError, match="PAIRRIGHT_ENROLLMENT"):
        create_app(tmp_path)
