"""TriagePII test suite - detection, decoding, masking, scoring, end to end."""
from __future__ import annotations

import base64
import json

from triagepii.decode import decode_token, looks_encrypted
from triagepii.detectors import (
    Finding,
    is_benign_token,
    is_generic_secret,
    validate_luhn,
    validate_ssn,
)
from triagepii.mask import mask_finding
from triagepii.report import render_json
from triagepii.scanner import ScanConfig, scan_path, scan_text
from triagepii.scorer import score_file
from triagepii.signatures import load_signatures

SIGS = load_signatures()
CFG = ScanConfig()


# ---- validators -------------------------------------------------------------

def test_luhn_valid_and_invalid():
    assert validate_luhn("4111111111111111")      # Visa test number
    assert validate_luhn("5555555555554444")      # Mastercard test number
    assert not validate_luhn("4111111111111112")   # last digit broken
    assert not validate_luhn("1234")               # too short


def test_ssn_range_check():
    assert validate_ssn("123-45-6789")
    assert not validate_ssn("000-45-6789")   # area 000
    assert not validate_ssn("666-45-6789")   # area 666
    assert not validate_ssn("900-45-6789")   # area 9xx
    assert not validate_ssn("123-00-6789")   # group 00
    assert not validate_ssn("123-45-0000")   # serial 0000


# ---- entropy false-positive guards -----------------------------------------

def test_hash_and_uuid_are_not_secrets():
    sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    uuid = "550e8400-e29b-41d4-a716-446655440000"
    for token in (sha256, md5, uuid):
        assert is_benign_token(token)
        assert not is_generic_secret(token, 4.0)


def test_generic_secret_detected():
    assert is_generic_secret("Rk9d2LmQ7pZx1TnW4bV", 4.0)   # mixed high-entropy
    assert not is_generic_secret("hello", 4.0)              # too short/low entropy


# ---- decode engine ----------------------------------------------------------

def test_base64_hidden_secret_recovered():
    token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    blob = base64.b64encode(f"leaked {token} here".encode()).decode()
    layers = decode_token(blob, max_depth=3)
    assert any("base64" in layer.chain and token in layer.text for layer in layers)


def test_encrypted_blob_flagged_not_decoded():
    import hashlib
    blob = base64.b64encode(hashlib.sha512(b"seed").digest()[:48]).decode()
    assert looks_encrypted(blob, 4.0)
    # and it must NOT yield a printable decoded layer (we never "read" it)
    assert not any(not layer.brute for layer in decode_token(blob))


# ---- masking ----------------------------------------------------------------

def _finding(value, category, strategy):
    return Finding(detector="x", name="x", category=category, value=value,
                   score=1, severity="high", reason="", mask_strategy=strategy)


def test_masking_hides_middle_reveals_tail():
    assert mask_finding(_finding("AKIAIOSFODNN7EXAMPLE", "secret_live", "keyid")).endswith("MPLE")
    assert "IOSFODNN" not in mask_finding(_finding("AKIAIOSFODNN7EXAMPLE", "secret_live", "keyid"))
    assert mask_finding(_finding("123-45-6789", "pii_gov_id", "last4")).endswith("6789")
    assert "45" not in mask_finding(_finding("123-45-6789", "pii_gov_id", "last4"))
    email = mask_finding(_finding("jane.doe@example.com", "pii_contact", "email"))
    assert email.endswith(".com") and "jane.doe" not in email


def test_scan_masks_by_default_and_unmask_reveals():
    text = "aws_key=AKIAIOSFODNN7EXAMPLE"
    masked = scan_text(text, "t", SIGS, ScanConfig(mask=True))
    assert masked[0].masked and "IOSFODNN" not in masked[0].value
    raw = scan_text(text, "t", SIGS, ScanConfig(mask=False))
    assert raw[0].value == "AKIAIOSFODNN7EXAMPLE"


# ---- scoring ----------------------------------------------------------------

def test_clean_scores_low():
    assert score_file("clean", []).verdict == "LOW"


def test_live_secret_hard_escalates_to_high():
    f = _finding("AKIAIOSFODNN7EXAMPLE", "secret_live", "keyid")
    f.score = 45
    fs = score_file("s", [f])
    assert fs.escalated and fs.verdict == "HIGH"


def test_pii_and_secret_reach_critical():
    aws = _finding("AKIAIOSFODNN7EXAMPLE", "secret_live", "keyid"); aws.score = 45
    ssn = _finding("123-45-6789", "pii_gov_id", "last4"); ssn.score = 40
    assert score_file("s", [aws, ssn]).verdict == "CRITICAL"


def test_encrypted_only_is_info():
    enc = _finding("blob", "encrypted", "encrypted"); enc.score = 0
    assert score_file("s", [enc]).verdict == "INFO"


# ---- end to end -------------------------------------------------------------

def test_scan_samples_end_to_end():
    file_scores, summary = scan_path("samples", CFG)
    by_source = {fs.source.replace("\\", "/"): fs for fs in file_scores}

    # base64-hidden GitHub token recovered via the decode path
    hidden = by_source["samples/build_hidden.log"]
    assert any(f.detector == "github_token" and f.chain == "base64" for f in hidden.findings)

    # encrypted blob flagged, not decrypted
    blob = by_source["samples/backup_blob.txt"]
    assert blob.verdict == "INFO"
    assert all(f.category == "encrypted" for f in blob.findings)

    # clean + false-positive trap produce no findings at all
    assert "samples/clean.log" not in by_source
    assert "samples/fp_trap.log" not in by_source

    # everything masked by default
    for fs in file_scores:
        for f in fs.findings:
            assert f.masked


def test_json_output_is_masked():
    file_scores, summary = scan_path("samples/app_secrets.env", CFG)
    payload = json.loads(render_json(file_scores, summary, unmask=False))
    values = [f["value"] for fs in payload["worklist"] for f in fs["findings"]]
    assert all("abcdefghijklmnop" not in v for v in values)   # raw token never leaks
    assert payload["unmasked"] is False
