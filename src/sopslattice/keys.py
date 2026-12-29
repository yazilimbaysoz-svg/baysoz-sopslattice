"""Baysöz Labs <baysozlabs@proton.me> — age/SOPS master-key parsing and Bech32 algebra."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from .model import KeyKind, MasterKey, QuantumPosture

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_CONST = 1
P = (1 << 255) - 19

_KNOWN_AGE_HRPS = {
    "age": (KeyKind.AGE_X25519, QuantumPosture.LEGACY_NON_PQ, 32),
    "age1pq": (KeyKind.AGE_PQ, QuantumPosture.HYBRID_PQ, 1216),
    "age1tag": (KeyKind.AGE_TAG, QuantumPosture.LEGACY_NON_PQ, 33),
    "age1tagpq": (KeyKind.AGE_TAG_PQ, QuantumPosture.HYBRID_PQ, 1249),
}

_AWS_KMS_RE = re.compile(
    r"^arn:(?P<partition>aws|aws-us-gov|aws-cn):kms:(?P<region>[a-z0-9-]+):"
    r"(?P<account>\d{12}):key/(?P<key>[0-9a-fA-F-]{36})$"
)
_GCP_KMS_RE = re.compile(
    r"^projects/(?P<project>[a-z0-9-]+)/locations/(?P<location>[a-z0-9-]+)/"
    r"keyRings/(?P<ring>[a-zA-Z0-9_-]+)/cryptoKeys/(?P<key>[a-zA-Z0-9_-]+)$"
)
_AZURE_KV_RE = re.compile(
    r"^https://(?P<vault>[a-zA-Z0-9-]+)\.vault\.azure\.net/keys/"
    r"(?P<key>[a-zA-Z0-9-]+)(?:/(?P<version>[0-9a-f]{32}))?$"
)
_HCKMS_RE = re.compile(r"^hckms://(?P<host>[^/]+)/kms/keystores/(?P<store>[^/]+)/keys/(?P<key>[^/]+)$")
_VAULT_URI_RE = re.compile(
    r"^(?P<scheme>https)://(?P<host>[^/:]+)(?::(?P<port>\d+))?"
    r"/v1/(?P<mount>[a-zA-Z0-9_/-]+)/keys/(?P<key>[a-zA-Z0-9_.-]+)$"
)
_PGP_HEX_RE = re.compile(r"^[0-9A-Fa-f]{16,40}$")
_SSH_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com)\s+[A-Za-z0-9+/=]+")


def bech32_polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for idx, gen in enumerate(BECH32_GEN):
            if (top >> idx) & 1:
                chk ^= gen
    return chk


def bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def bech32_create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32_CONST
    return [(polymod >> 5 * (5 - idx)) & 31 for idx in range(6)]


def bech32_verify(hrp: str, data: list[int]) -> bool:
    return bech32_polymod(bech32_hrp_expand(hrp) + data) == BECH32_CONST


def convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError("invalid bit group for bech32 conversion")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (tobits - bits)) & maxv)
    elif not pad and (bits >= frombits or ((acc << (tobits - bits)) & maxv)):
        raise ValueError("invalid padding for bech32 conversion")
    return out


def bech32_decode(bech: str) -> tuple[str, list[int]]:
    if len(bech) < 8 or len(bech) > 4096:
        raise ValueError("invalid bech32 length")
    lower = bech.lower()
    if any(ord(char) < 33 or ord(char) > 126 for char in lower):
        raise ValueError("invalid bech32 characters")
    sep = lower.rfind("1")
    if sep < 1 or sep + 7 > len(lower):
        raise ValueError("invalid bech32 separator")
    hrp = lower[:sep]
    data_part = lower[sep + 1 :]
    data = []
    for char in data_part:
        if char not in BECH32_CHARSET:
            raise ValueError("invalid bech32 data character")
        data.append(BECH32_CHARSET.index(char))
    if not bech32_verify(hrp, data):
        raise ValueError("invalid bech32 checksum")
    return hrp, data[:-6]


def bech32_encode(hrp: str, data: list[int]) -> str:
    combined = data + bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(BECH32_CHARSET[value] for value in combined)


def cswap(swap: int, x2: int, x3: int) -> tuple[int, int]:
    dummy = swap * (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy


def x25519_basepoint(scalar: bytes) -> bytes:
    """RFC 7748 Section 5 X25519(secret, basepoint), pure Python."""
    if len(scalar) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    e = int.from_bytes(bytes(k), "little")
    x1 = 9
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (e >> t) & 1
        swap ^= kt
        x2, x3 = cswap(swap, x2, x3)
        z2, z3 = cswap(swap, z2, z3)
        swap = kt
        a24 = 121665
        a = (x2 + z2) % P
        aa = (a * a) % P
        b = (x2 - z2) % P
        bb = (b * b) % P
        e_val = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = (d * a) % P
        cb = (c * b) % P
        x3 = pow(da + cb, 2, P)
        z3 = (x1 * pow(da - cb, 2, P)) % P
        x2 = (aa * bb) % P
        z2 = (e_val * (aa + a24 * e_val)) % P
    x2, x3 = cswap(swap, x2, x3)
    z2, z3 = cswap(swap, z2, z3)
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public_key_from_age_identity(identity: str) -> str:
    """Derive an age X25519 recipient from an AGE-SECRET-KEY-1 identity."""
    hrp, data = bech32_decode(identity.strip())
    if hrp != "age-secret-key-":
        raise ValueError("unsupported age identity HRP")
    key_bytes = bytes(convertbits(data, 5, 8, pad=False))
    if len(key_bytes) != 32:
        raise ValueError("age X25519 identity must decode to 32 bytes")
    pub = x25519_basepoint(key_bytes)
    return bech32_encode("age", convertbits(pub, 8, 5))


def origin_from_uri(raw: str) -> str:
    match = _VAULT_URI_RE.match(raw.strip())
    if match:
        port = f":{match.group('port')}" if match.group("port") else ""
        return f"{match.group('scheme')}://{match.group('host')}{port}"
    if raw.startswith("https://"):
        return raw.split("/", 3)[2]
    return raw.split(":", 1)[0] if ":" in raw and not raw.startswith("arn:") else raw


def _invalid(raw: str, canonical: str, kind: KeyKind, error: str) -> MasterKey:
    return MasterKey(
        raw=raw,
        canonical=canonical,
        kind=kind,
        posture=QuantumPosture.UNKNOWN,
        origin="invalid",
        valid=False,
        error=error,
    )


def parse_master_key(raw: str) -> MasterKey:
    """Parse one SOPS master-key identifier into a canonical, classified identity."""
    value = raw.strip()
    if not value:
        return _invalid(raw, "", KeyKind.UNKNOWN, "empty master key identifier")

    for hrp, (kind, posture, expected_bytes) in sorted(
        _KNOWN_AGE_HRPS.items(), key=lambda item: -len(item[0])
    ):
        if value.lower().startswith(hrp + "1"):
            try:
                decoded_hrp, data = bech32_decode(value)
                payload = bytes(convertbits(data, 5, 8, pad=False))
                if decoded_hrp != hrp:
                    raise ValueError("bech32 HRP mismatch")
                if len(payload) != expected_bytes:
                    raise ValueError(
                        f"invalid {hrp} payload length {len(payload)} (expected {expected_bytes})"
                    )
                canonical = bech32_encode(decoded_hrp, data)
                if canonical != value.lower():
                    raise ValueError("non-canonical bech32 encoding")
                return MasterKey(
                    raw=raw,
                    canonical=canonical,
                    kind=kind,
                    posture=posture,
                    origin="age",
                )
            except ValueError as exc:
                return _invalid(raw, value.lower(), kind, str(exc))

    if value.lower().startswith("age1"):
        return _invalid(raw, value.lower(), KeyKind.AGE_PLUGIN, "unknown age recipient HRP")

    if _SSH_RE.match(value):
        parts = value.split()
        canonical = parts[0] + " " + parts[1]
        return MasterKey(
            raw=raw,
            canonical=canonical,
            kind=KeyKind.SSH,
            posture=QuantumPosture.LEGACY_NON_PQ,
            origin="ssh",
            note="SSH recipient keys are not post-quantum and embed a public key tag",
        )

    if _PGP_HEX_RE.match(value):
        canonical = "pgp/" + value.upper()
        return MasterKey(
            raw=raw,
            canonical=canonical,
            kind=KeyKind.PGP,
            posture=QuantumPosture.EXTERNAL_INVENTORY,
            origin="pgp",
        )

    aws = _AWS_KMS_RE.match(value)
    if aws:
        canonical = "aws-kms/" + value.lower()
        return MasterKey(
            raw=raw,
            canonical=canonical,
            kind=KeyKind.AWS_KMS,
            posture=QuantumPosture.EXTERNAL_INVENTORY,
            origin=aws.group("account"),
            note=f"region={aws.group('region')} partition={aws.group('partition')}",
        )

    gcp = _GCP_KMS_RE.match(value)
    if gcp:
        canonical = "gcp-kms/" + value
        return MasterKey(
            raw=raw,
            canonical=canonical,
            kind=KeyKind.GCP_KMS,
            posture=QuantumPosture.EXTERNAL_INVENTORY,
            origin=gcp.group("project"),
            note=f"location={gcp.group('location')}",
        )

    azure = _AZURE_KV_RE.match(value)
    if azure:
        canonical = "azure-kv/" + value.lower()
        return MasterKey(
            raw=raw,
            canonical=canonical,
            kind=KeyKind.AZURE_KV,
            posture=QuantumPosture.EXTERNAL_INVENTORY,
            origin=azure.group("vault"),
        )

    huawei = _HCKMS_RE.match(value)
    if huawei:
        canonical = "huawei-kms/" + value
        return MasterKey(
            raw=raw,
            canonical=canonical,
            kind=KeyKind.HUAWEI_KMS,
            posture=QuantumPosture.EXTERNAL_INVENTORY,
            origin=huawei.group("host"),
        )

    if value.startswith("https://"):
        vault = _VAULT_URI_RE.match(value)
        if vault:
            port = f":{vault.group('port')}" if vault.group("port") else ""
            return MasterKey(
                raw=raw,
                canonical="vault-transit/" + value,
                kind=KeyKind.VAULT_TRANSIT,
                posture=QuantumPosture.EXTERNAL_INVENTORY,
                origin=f"https://{vault.group('host')}{port}",
                note=f"mount={vault.group('mount')} key={vault.group('key')}",
            )
        return _invalid(raw, value, KeyKind.UNKNOWN, "unrecognized HTTPS key URI")

    return _invalid(raw, value, KeyKind.UNKNOWN, "unrecognized SOPS master key format")


def parse_key_field(value: Any, field_name: str) -> list[str]:
    """Mirror SOPS config.parseKeyField: string CSV or list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, list):
        result: list[str] = []
        for item in value:
            if isinstance(item, str):
                result.append(item.strip())
            else:
                raise ValueError(f"invalid {field_name} key configuration: expected string in list")
        return result
    raise ValueError(f"invalid {field_name} key configuration: expected string or list of strings")


def flatten_enc_value(value: str) -> str:
    """Extract the base64 ciphertext from a SOPS ENC[...] value for structural checks."""
    prefix = "ENC[AES256_GCM,data:"
    if not value.startswith(prefix) or not value.endswith("]"):
        return ""
    body = value[len(prefix) : -1]
    parts = body.split(",")
    for part in parts:
        if part.startswith("data:"):
            return part[5:]
    return ""


def validate_enc_blob(value: str) -> list[str]:
    """Validate SOPS AES256_GCM encrypted-value syntax without decrypting."""
    defects: list[str] = []
    if not isinstance(value, str):
        return ["encrypted value is not a string"]
    if not value.startswith("ENC[AES256_GCM,") or not value.endswith("]"):
        return ["malformed ENC[AES256_GCM,...] envelope"]
    inner = value[len("ENC[AES256_GCM,") : -1]
    fields: dict[str, str] = {}
    for token in inner.split(","):
        if ":" not in token:
            defects.append(f"malformed ENC field {token!r}")
            continue
        key, val = token.split(":", 1)
        if key in fields:
            defects.append(f"duplicate ENC field {key}")
        fields[key] = val
    for required in ("data", "iv", "tag", "type"):
        if required not in fields:
            defects.append(f"missing ENC field {required}")
    if defects:
        return defects
    for name in ("data", "iv", "tag"):
        raw = fields[name]
        try:
            decoded = base64.b64decode(raw, validate=True)
        except (ValueError, binascii.Error):
            defects.append(f"invalid base64 in ENC field {name}")
            continue
        if name == "iv" and len(decoded) != 16:
            defects.append(f"ENC iv must be 16 bytes, got {len(decoded)}")
        if name == "tag" and len(decoded) != 16:
            defects.append(f"ENC tag must be 16 bytes, got {len(decoded)}")
    if fields["type"] not in {"str", "int", "float", "bool"}:
        defects.append(f"unsupported ENC value type {fields['type']}")
    return defects
