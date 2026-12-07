"""Signing: DSSE-style envelope around the canonical graph and findings JSON.

Supports both legacy Ed25519 single-signing and post-quantum dual-signing
(Ed25519 + final NIST FIPS 204 ML-DSA-65, empty context ctx=b"").
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from dilithium_py.ml_dsa import ML_DSA_65

from .model import DependencyGraph

PAYLOAD_TYPE = "application/vnd.g1163rt.estate-graph+json"
PAYLOAD_TYPE_FINDINGS = "application/vnd.g1163rt.estate-findings+json"
DEFAULT_TTL_SECONDS = 86400

ALG_ED25519 = "Ed25519"
ALG_ML_DSA_65 = "ML-DSA-65"
SIGNING_PROFILE_DUAL = "dual:ed25519+ml-dsa-65"

SIGNATURE_BASIS_DUAL_VERIFIED = "dual-verified"
SIGNATURE_BASIS_SINGLE_VERIFIED = "single-verified"
SIGNATURE_BASIS_DUAL_REQUIRED = "dual-required"
SIGNATURE_BASIS_DUAL_MISSING_MLDSA = "dual-missing-mldsa"
SIGNATURE_BASIS_DUAL_MISSING_ED25519 = "dual-missing-ed25519"
SIGNATURE_BASIS_DUAL_INVALID_MLDSA = "dual-invalid-mldsa"
SIGNATURE_BASIS_DUAL_INVALID_ED25519 = "dual-invalid-ed25519"
SIGNATURE_BASIS_SINGLE_INVALID = "single-invalid"
SIGNATURE_BASIS_UNSUPPORTED_PROFILE = "unsupported-signing-profile"

WORM_GENESIS_HASH = "0" * 64


def _pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-auth encoding: DSSEv1 <len> <type> <len> <payload>."""
    pt = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(pt), pt, len(payload), payload)


def keyid_for(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def mldsa_keyid_for(public_key_bytes: bytes) -> str:
    return "mldsa65-" + hashlib.sha256(public_key_bytes).hexdigest()[:16]


def generate_mldsa65_keypair(out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pub_raw, priv_raw = ML_DSA_65.keygen()
    priv_path = out / "mldsa65_private.key"
    pub_path = out / "mldsa65_public.key"
    priv_path.write_text(base64.b64encode(priv_raw).decode("ascii"), encoding="ascii")
    if os.name == "posix":
        os.chmod(priv_path, 0o600)
    pub_path.write_text(base64.b64encode(pub_raw).decode("ascii"), encoding="ascii")
    return priv_path, pub_path


def load_mldsa65_private_key(path: str | Path) -> bytes:
    raw = base64.b64decode(Path(path).read_text(encoding="ascii").strip())
    if len(raw) != 4032:
        raise ValueError(f"{path} is not a valid FIPS 204 ML-DSA-65 private key (expected 4032 bytes)")
    return raw


def load_mldsa65_public_key(path: str | Path) -> bytes:
    raw = base64.b64decode(Path(path).read_text(encoding="ascii").strip())
    if len(raw) != 1952:
        raise ValueError(f"{path} is not a valid FIPS 204 ML-DSA-65 public key (expected 1952 bytes)")
    return raw


def generate_keypair(out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    priv_path = out / "private.pem"
    pub_path = out / "public.pem"
    priv_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    if os.name == "posix":
        os.chmod(priv_path, 0o600)
    pub_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    # Also generate companion FIPS 204 ML-DSA-65 keypair for dual-signing
    generate_mldsa65_keypair(out)
    return priv_path, pub_path


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


@dataclass
class DualKeyRing:
    """Manages active + retired overlapping Ed25519 and ML-DSA-65 keypairs."""

    ed_private: Ed25519PrivateKey
    mldsa_private: bytes
    mldsa_public: bytes
    ed_public_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    mldsa_public_keys: dict[str, bytes] = field(default_factory=dict)

    @classmethod
    def generate(cls) -> "DualKeyRing":
        ed_priv = Ed25519PrivateKey.generate()
        pq_pub, pq_priv = ML_DSA_65.keygen()
        kr = cls(ed_private=ed_priv, mldsa_private=pq_priv, mldsa_public=pq_pub)
        kr.ed_public_keys[keyid_for(ed_priv.public_key())] = ed_priv.public_key()
        kr.mldsa_public_keys[mldsa_keyid_for(pq_pub)] = pq_pub
        return kr

    @property
    def ed_keyid(self) -> str:
        return keyid_for(self.ed_private.public_key())

    @property
    def mldsa_keyid(self) -> str:
        return mldsa_keyid_for(self.mldsa_public)

    def rotate(self) -> tuple[str, str]:
        """Rotate both Ed25519 and ML-DSA-65 keypairs while retaining retired public keys."""
        ed_priv = Ed25519PrivateKey.generate()
        pq_pub, pq_priv = ML_DSA_65.keygen()
        self.ed_private = ed_priv
        self.mldsa_private = pq_priv
        self.mldsa_public = pq_pub
        ed_kid = keyid_for(ed_priv.public_key())
        pq_kid = mldsa_keyid_for(pq_pub)
        self.ed_public_keys[ed_kid] = ed_priv.public_key()
        self.mldsa_public_keys[pq_kid] = pq_pub
        return ed_kid, pq_kid

    def public_keys_schema(self) -> dict[str, Any]:
        keys: list[dict[str, Any]] = []
        active_ed = self.ed_keyid
        active_pq = self.mldsa_keyid
        for kid, pub in self.ed_public_keys.items():
            raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            keys.append(
                {
                    "key_id": kid,
                    "alg": ALG_ED25519,
                    "public_key_b64": base64.b64encode(raw).decode("ascii"),
                    "status": "active" if kid == active_ed else "retired_verifying",
                }
            )
        for kid, pub_raw in self.mldsa_public_keys.items():
            keys.append(
                {
                    "key_id": kid,
                    "alg": ALG_ML_DSA_65,
                    "public_key_b64": base64.b64encode(pub_raw).decode("ascii"),
                    "status": "active" if kid == active_pq else "retired_verifying",
                }
            )
        return {"keys": keys}


def sign_graph(
    graph: DependencyGraph,
    private_key: Ed25519PrivateKey,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    mldsa_private_key: bytes | None = None,
    mldsa_public_key: bytes | None = None,
) -> dict:
    """Apply the TTL and return the DSSE envelope as a plain dict.

    When mldsa_private_key is provided, stamps signing_profile='dual:ed25519+ml-dsa-65'
    inside the signed payload and attaches both Ed25519 and ML-DSA-65 (FIPS 204, ctx=b'') signatures.
    """
    graph.expires_at = graph.issued_at + ttl_seconds
    if mldsa_private_key is not None:
        graph.signing_profile = SIGNING_PROFILE_DUAL
    payload = graph.canonical_json()
    pae = _pae(PAYLOAD_TYPE, payload)
    ed_sig = private_key.sign(pae)
    signatures = [
        {
            "keyid": keyid_for(private_key.public_key()),
            "alg": ALG_ED25519,
            "sig": base64.b64encode(ed_sig).decode("ascii"),
        }
    ]
    if mldsa_private_key is not None:
        pq_pub = mldsa_public_key if mldsa_public_key is not None else ML_DSA_65.pk_from_sk(mldsa_private_key)
        pq_sig = ML_DSA_65.sign(mldsa_private_key, pae, ctx=b"")
        signatures.append(
            {
                "keyid": mldsa_keyid_for(pq_pub),
                "alg": ALG_ML_DSA_65,
                "sig": base64.b64encode(pq_sig).decode("ascii"),
            }
        )
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": signatures,
    }


def sign_findings(
    findings: dict[str, Any],
    private_key: Ed25519PrivateKey,
    mldsa_private_key: bytes | None = None,
    mldsa_public_key: bytes | None = None,
) -> dict:
    """Sign an estate findings document as a DSSE envelope (dual-signed when mldsa_private_key is supplied)."""
    doc = dict(findings)
    if mldsa_private_key is not None:
        doc["signing_profile"] = SIGNING_PROFILE_DUAL
    payload = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = _pae(PAYLOAD_TYPE_FINDINGS, payload)
    ed_sig = private_key.sign(pae)
    signatures = [
        {
            "keyid": keyid_for(private_key.public_key()),
            "alg": ALG_ED25519,
            "sig": base64.b64encode(ed_sig).decode("ascii"),
        }
    ]
    if mldsa_private_key is not None:
        pq_pub = mldsa_public_key if mldsa_public_key is not None else ML_DSA_65.pk_from_sk(mldsa_private_key)
        pq_sig = ML_DSA_65.sign(mldsa_private_key, pae, ctx=b"")
        signatures.append(
            {
                "keyid": mldsa_keyid_for(pq_pub),
                "alg": ALG_ML_DSA_65,
                "sig": base64.b64encode(pq_sig).decode("ascii"),
            }
        )
    return {
        "payloadType": PAYLOAD_TYPE_FINDINGS,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": signatures,
    }


def compute_worm_entry_hash(seq: int, timestamp: int, event_type: str, prev_hash: str, payload: dict[str, Any]) -> str:
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    preimage = f"{seq}|{timestamp}|{event_type}|{prev_hash}|".encode("utf-8") + canon
    return hashlib.sha256(preimage).hexdigest()


def append_worm_entry(
    chain: list[dict[str, Any]],
    event_type: str,
    payload: dict[str, Any],
    private_key: Ed25519PrivateKey,
    mldsa_private_key: bytes | None = None,
    mldsa_public_key: bytes | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Append a hash-chained WORM entry (dual-signed when mldsa_private_key is provided)."""
    seq = len(chain) + 1
    prev_hash = chain[-1]["entry_hash"] if chain else WORM_GENESIS_HASH
    ts = int(now if now is not None else time.time())
    body = dict(payload)
    if mldsa_private_key is not None:
        body["signing_profile"] = SIGNING_PROFILE_DUAL
    entry_hash = compute_worm_entry_hash(seq, ts, event_type, prev_hash, body)
    msg = entry_hash.encode("ascii")
    ed_sig = private_key.sign(msg)
    entry: dict[str, Any] = {
        "seq": seq,
        "timestamp": ts,
        "event_type": event_type,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "key_id": keyid_for(private_key.public_key()),
        "signature": base64.b64encode(ed_sig).decode("ascii"),
        "payload": body,
    }
    if mldsa_private_key is not None:
        pq_pub = mldsa_public_key if mldsa_public_key is not None else ML_DSA_65.pk_from_sk(mldsa_private_key)
        pq_sig = ML_DSA_65.sign(mldsa_private_key, msg, ctx=b"")
        entry["signing_profile"] = SIGNING_PROFILE_DUAL
        entry["mldsa_key_id"] = mldsa_keyid_for(pq_pub)
        entry["mldsa_signature"] = base64.b64encode(pq_sig).decode("ascii")
    chain.append(entry)
    return entry


def envelope_to_json(envelope: dict) -> str:
    return json.dumps(envelope, indent=2, sort_keys=True) + "\n"
