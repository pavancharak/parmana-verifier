"""Trust-file signing (decision D30), matching test/trust-signature.test.mjs."""

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from parmana_verifier.cli import main
from parmana_verifier.trust_signature import verify_trust_file_signature

VECTOR = json.loads(
    (Path(__file__).resolve().parents[2] / "test" / "vectors" / "downgrade-guard" / "hybrid-both-required.json").read_text(
        encoding="utf-8"
    )
)


def _anchor():
    key = Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return key, pem


def _trust_bytes():
    return json.dumps(VECTOR["trust"]).encode("utf-8")


def _workdir(tmp_path, anchor_pem):
    (tmp_path / "anchor.pem").write_bytes(anchor_pem)
    (tmp_path / "proof.json").write_text(json.dumps(VECTOR["record"]), encoding="utf-8")
    return tmp_path


def test_signature_over_exact_bytes_verifies():
    key, pem = _anchor()
    data = _trust_bytes()
    assert verify_trust_file_signature(data, key.sign(data), pem) == {"valid": True}


def test_signature_fails_once_bytes_change():
    key, pem = _anchor()
    data = _trust_bytes()
    changed = data.replace(b"2025-01-01", b"2020-01-01")
    assert verify_trust_file_signature(changed, key.sign(data), pem)["valid"] is False


def test_signature_by_another_key_is_refused():
    _, pem = _anchor()
    other, _ = _anchor()
    data = _trust_bytes()
    assert verify_trust_file_signature(data, other.sign(data), pem)["valid"] is False


def test_cli_accepts_a_signed_trust_file(tmp_path):
    key, pem = _anchor()
    work = _workdir(tmp_path, pem)
    data = _trust_bytes()
    (work / "trust.json").write_bytes(data)
    (work / "trust.json.sig").write_bytes(key.sign(data))

    code = main([str(work / "proof.json"), str(work / "trust.json"), "--trust-anchor", str(work / "anchor.pem")])
    assert code == 0


def test_cli_refuses_a_missing_signature(tmp_path, capsys):
    _, pem = _anchor()
    work = _workdir(tmp_path, pem)
    (work / "trust.json").write_bytes(_trust_bytes())

    code = main([str(work / "proof.json"), str(work / "trust.json"), "--trust-anchor", str(work / "anchor.pem")])
    assert code == 2
    assert "missing or unreadable" in capsys.readouterr().err


def test_cli_refuses_an_edited_trust_file(tmp_path, capsys):
    key, pem = _anchor()
    work = _workdir(tmp_path, pem)
    (work / "trust.json.sig").write_bytes(key.sign(_trust_bytes()))
    (work / "trust.json").write_bytes(_trust_bytes().replace(b"2025-01-01", b"2020-01-01"))

    code = main([str(work / "proof.json"), str(work / "trust.json"), "--trust-anchor", str(work / "anchor.pem")])
    assert code == 2
    assert "does not verify against the trust anchor" in capsys.readouterr().err


def test_cli_requires_an_anchor_unless_unsigned_is_given(tmp_path, capsys):
    _, pem = _anchor()
    work = _workdir(tmp_path, pem)
    (work / "trust.json").write_bytes(_trust_bytes())

    code = main([str(work / "proof.json"), str(work / "trust.json")])
    assert code == 2
    assert "must be signed" in capsys.readouterr().err


def test_cli_unsigned_mode_warns_and_reports_untrusted(tmp_path, capsys):
    _, pem = _anchor()
    work = _workdir(tmp_path, pem)
    (work / "trust.json").write_bytes(_trust_bytes())

    code = main([str(work / "proof.json"), str(work / "trust.json"), "--unsigned-trust"])
    captured = capsys.readouterr()
    assert code == 0
    assert "not signed" in captured.err
    assert json.loads(captured.out)["trustSigned"] is False


def test_cli_anchor_and_unsigned_together_is_a_usage_error(tmp_path):
    _, pem = _anchor()
    work = _workdir(tmp_path, pem)
    (work / "trust.json").write_bytes(_trust_bytes())

    code = main([str(work / "proof.json"), str(work / "trust.json"), "--trust-anchor", str(work / "anchor.pem"), "--unsigned-trust"])
    assert code == 2
