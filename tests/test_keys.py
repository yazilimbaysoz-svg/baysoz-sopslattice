"""Baysöz Labs <baysozlabs@proton.me> — Bech32/age/SOPS key algebra tests."""

from __future__ import annotations

import pytest

from sopslattice.keys import (
    bech32_decode,
    bech32_encode,
    convertbits,
    parse_key_field,
    parse_master_key,
    public_key_from_age_identity,
    validate_enc_blob,
    x25519_basepoint,
)
from sopslattice.model import KeyKind, QuantumPosture

from .conftest import AGE_LEGACY_VECTOR, AGE_PQ_VECTOR, AGE_IDENTITY_VECTOR, make_enc, make_pq_recipient


def test_rfc7748_x25519_vector() -> None:
    secret = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert x25519_basepoint(secret).hex() == expected


def test_age_spec_identity_to_recipient_vector() -> None:
    assert public_key_from_age_identity(AGE_IDENTITY_VECTOR) == AGE_LEGACY_VECTOR


def test_bech32_roundtrip_and_checksum() -> None:
    data = convertbits(bytes(range(32)), 8, 5)
    encoded = bech32_encode("age", data)
    hrp, decoded = bech32_decode(encoded)
    assert hrp == "age"
    assert decoded == data
    assert bytes(convertbits(decoded, 5, 8, pad=False)) == bytes(range(32))
    tampered = encoded[:-1] + ("q" if encoded[-1] != "q" else "p")
    with pytest.raises(ValueError, match="checksum"):
        bech32_decode(tampered)


def test_legacy_and_pq_classification() -> None:
    legacy = parse_master_key(AGE_LEGACY_VECTOR)
    assert legacy.valid and legacy.kind == KeyKind.AGE_X25519
    assert legacy.posture == QuantumPosture.LEGACY_NON_PQ
    pq = parse_master_key(AGE_PQ_VECTOR)
    assert pq.valid and pq.kind == KeyKind.AGE_PQ
    assert pq.posture == QuantumPosture.HYBRID_PQ
    assert pq.canonical == AGE_PQ_VECTOR
    generated = parse_master_key(make_pq_recipient(9))
    assert generated.valid and generated.kind == KeyKind.AGE_PQ


def test_invalid_age_payload_and_unknown_hrp() -> None:
    bad_len = bech32_encode("age", convertbits(b"short", 8, 5))
    key = parse_master_key(bad_len)
    assert not key.valid and "payload length" in key.error
    unknown = parse_master_key("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
    assert not unknown.valid


@pytest.mark.parametrize(
    ("raw", "kind"),
    [
        ("arn:aws:kms:eu-central-1:123456789012:key/12345678-1234-1234-1234-123456789012", KeyKind.AWS_KMS),
        ("projects/acme/locations/europe-west1/keyRings/kr/cryptoKeys/ck", KeyKind.GCP_KMS),
        ("https://acme.vault.azure.net/keys/master/0123456789abcdef0123456789abcdef", KeyKind.AZURE_KV),
        ("hckms://kms.eu-de.myhuaweicloud.com/kms/keystores/s1/keys/k1", KeyKind.HUAWEI_KMS),
        ("https://vault.internal.example:8200/v1/transit/keys/prod", KeyKind.VAULT_TRANSIT),
        ("A" * 40, KeyKind.PGP),
        ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePublicKeyData", KeyKind.SSH),
    ],
)
def test_cloud_and_pgp_key_parsing(raw: str, kind: KeyKind) -> None:
    key = parse_master_key(raw)
    assert key.valid and key.kind == kind
    assert key.posture in {QuantumPosture.EXTERNAL_INVENTORY, QuantumPosture.LEGACY_NON_PQ}


def test_vault_origin_extraction() -> None:
    key = parse_master_key("https://vault.internal.example:8200/v1/transit/keys/prod")
    assert key.origin == "https://vault.internal.example:8200"


def test_parse_key_field_csv_and_list() -> None:
    assert parse_key_field("a, b ,c", "age") == ["a", "b", "c"]
    assert parse_key_field(["a", "b"], "age") == ["a", "b"]
    assert parse_key_field(None, "age") == []
    with pytest.raises(ValueError):
        parse_key_field([1], "age")


def test_enc_blob_structural_validation() -> None:
    assert validate_enc_blob(make_enc("secret")) == []
    assert validate_enc_blob("ENC[AES256_GCM,data:bm90YmFzZSE=,iv:AA==,tag:AA==,type:str]")
    assert validate_enc_blob("plaintext-secret")
    assert validate_enc_blob("ENC[AES256_GCM,data:AAAA,iv:AAAA,tag:AAAA,type:str]")
