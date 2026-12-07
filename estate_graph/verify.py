"""Consumer-side verification — the piece Docket or Warrant would call.

Fail closed, and say which way you failed: a bad signature, an expired
graph, and an unknown schema version are different events and raise
different exceptions. A consumer that cannot verify gets no graph at
all — there is no "use it anyway" path.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_65

from .model import SUPPORTED_VERSIONS, DependencyGraph
from .sign import (
    ALG_ED25519,
    ALG_ML_DSA_65,
    PAYLOAD_TYPE,
    PAYLOAD_TYPE_FINDINGS,
    SIGNATURE_BASIS_DUAL_INVALID_ED25519,
    SIGNATURE_BASIS_DUAL_INVALID_MLDSA,
    SIGNATURE_BASIS_DUAL_MISSING_ED25519,
    SIGNATURE_BASIS_DUAL_MISSING_MLDSA,
    SIGNATURE_BASIS_DUAL_REQUIRED,
    SIGNATURE_BASIS_DUAL_VERIFIED,
    SIGNATURE_BASIS_SINGLE_INVALID,
    SIGNATURE_BASIS_SINGLE_VERIFIED,
    SIGNATURE_BASIS_UNSUPPORTED_PROFILE,
    SIGNING_PROFILE_DUAL,
    WORM_GENESIS_HASH,
    DualKeyRing,
    _pae,
    compute_worm_entry_hash,
    keyid_for,
    mldsa_keyid_for,
)
from .sources.declared import DeclaredModel


class VerificationError(Exception):
    """Base class for all envelope verification failures."""


class BadSignature(VerificationError):
    def __init__(self, message: str, signature_basis: str = SIGNATURE_BASIS_SINGLE_INVALID):
        super().__init__(message)
        self.signature_basis = signature_basis


class ExpiredGraph(VerificationError):
    pass


class UnsupportedVersion(VerificationError):
    pass


class MalformedEnvelope(VerificationError):
    pass


@dataclass
class VerificationResult:
    signature_basis: str
    key_id: str = ""
    mldsa_key_id: str = ""
    signing_profile: str = ""
    graph: DependencyGraph | None = None
    payload: dict[str, Any] | None = None


def _build_key_maps(
    public_key: Ed25519PublicKey | None,
    mldsa_public_key: bytes | None,
    key_ring: DualKeyRing | None,
) -> tuple[dict[str, Ed25519PublicKey], dict[str, bytes]]:
    ed_keys: dict[str, Ed25519PublicKey] = {}
    pq_keys: dict[str, bytes] = {}
    if key_ring is not None:
        ed_keys.update(key_ring.ed_public_keys)
        pq_keys.update(key_ring.mldsa_public_keys)
    if public_key is not None:
        ed_keys[keyid_for(public_key)] = public_key
    if mldsa_public_key is not None:
        pq_keys[mldsa_keyid_for(mldsa_public_key)] = mldsa_public_key
    return ed_keys, pq_keys


def _verify_dsse_signatures(
    payload_type: str,
    payload_bytes: bytes,
    signatures: list[Any],
    ed_keys: dict[str, Ed25519PublicKey],
    pq_keys: dict[str, bytes],
    require_dual: bool,
) -> tuple[str, str, str, str]:
    """Verify DSSE signatures per signing_profile and require_dual policy.

    Returns (signature_basis, ed_kid, pq_kid, signing_profile).
    """
    try:
        payload_obj = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise MalformedEnvelope(f"payload is not valid JSON: {exc}") from exc
    profile = str(payload_obj.get("signing_profile", "")) if isinstance(payload_obj, dict) else ""
    pae = _pae(payload_type, payload_bytes)

    def _alg_of(entry: dict[str, Any]) -> str:
        if entry.get("alg"):
            return str(entry["alg"])
        kid = entry.get("keyid")
        if kid and kid in pq_keys:
            return ALG_ML_DSA_65
        return ALG_ED25519

    def _verify_ed(entry: dict[str, Any]) -> str | None:
        sig_b64 = entry.get("sig")
        if not isinstance(sig_b64, str):
            return None
        try:
            sig_raw = base64.b64decode(sig_b64)
        except Exception:
            return None
        kid = entry.get("keyid")
        candidates = (
            [(kid, ed_keys[kid])] if (kid is not None and kid in ed_keys) else (list(ed_keys.items()) if kid is None else [])
        )
        for c_kid, pub in candidates:
            try:
                pub.verify(sig_raw, pae)
                return c_kid
            except Exception:
                continue
        return None

    def _verify_pq(entry: dict[str, Any]) -> str | None:
        sig_b64 = entry.get("sig")
        if not isinstance(sig_b64, str):
            return None
        try:
            sig_raw = base64.b64decode(sig_b64)
        except Exception:
            return None
        kid = entry.get("keyid")
        candidates = (
            [(kid, pq_keys[kid])] if (kid is not None and kid in pq_keys) else (list(pq_keys.items()) if kid is None else [])
        )
        for c_kid, pub_raw in candidates:
            try:
                if ML_DSA_65.verify(pub_raw, pae, sig_raw, ctx=b""):
                    return c_kid
            except Exception:
                continue
        return None

    dict_sigs = [s for s in signatures if isinstance(s, dict)]

    if not profile:
        for entry in dict_sigs:
            if _alg_of(entry) != ALG_ED25519:
                continue
            ed_kid = _verify_ed(entry)
            if ed_kid is not None:
                if require_dual:
                    raise BadSignature(
                        "require_dual policy enabled: legacy single-signed artifact rejected",
                        signature_basis=SIGNATURE_BASIS_DUAL_REQUIRED,
                    )
                return SIGNATURE_BASIS_SINGLE_VERIFIED, ed_kid, "", ""
        raise BadSignature(
            "no signature verifies under the supplied key",
            signature_basis=SIGNATURE_BASIS_SINGLE_INVALID,
        )

    if profile == SIGNING_PROFILE_DUAL:
        ed_sigs = [s for s in dict_sigs if _alg_of(s) == ALG_ED25519]
        pq_sigs = [s for s in dict_sigs if _alg_of(s) == ALG_ML_DSA_65]
        if not ed_sigs:
            raise BadSignature(
                "artifact claims dual:ed25519+ml-dsa-65 but is missing Ed25519 signature",
                signature_basis=SIGNATURE_BASIS_DUAL_MISSING_ED25519,
            )
        if not pq_sigs:
            raise BadSignature(
                "artifact claims dual:ed25519+ml-dsa-65 but is missing ML-DSA-65 signature",
                signature_basis=SIGNATURE_BASIS_DUAL_MISSING_MLDSA,
            )
        verified_ed = None
        for entry in ed_sigs:
            verified_ed = _verify_ed(entry)
            if verified_ed is not None:
                break
        if verified_ed is None:
            raise BadSignature(
                "dual-signed artifact failed Ed25519 signature verification",
                signature_basis=SIGNATURE_BASIS_DUAL_INVALID_ED25519,
            )
        verified_pq = None
        for entry in pq_sigs:
            verified_pq = _verify_pq(entry)
            if verified_pq is not None:
                break
        if verified_pq is None:
            raise BadSignature(
                "dual-signed artifact failed ML-DSA-65 signature verification",
                signature_basis=SIGNATURE_BASIS_DUAL_INVALID_MLDSA,
            )
        return SIGNATURE_BASIS_DUAL_VERIFIED, verified_ed, verified_pq, profile

    raise BadSignature(
        f"unsupported signing_profile {profile!r}",
        signature_basis=SIGNATURE_BASIS_UNSUPPORTED_PROFILE,
    )


def verify_envelope_with_policy(
    envelope: dict,
    public_key: Ed25519PublicKey | None = None,
    now: int | None = None,
    *,
    mldsa_public_key: bytes | None = None,
    key_ring: DualKeyRing | None = None,
    require_dual: bool = False,
) -> VerificationResult:
    """Verify signature(s), payload type, schema version, and expiry, returning VerificationResult with signature_basis."""
    now = int(now if now is not None else time.time())
    if not isinstance(envelope, dict) or "payload" not in envelope:
        raise MalformedEnvelope("envelope is missing its payload")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise UnsupportedVersion(
            f"unexpected payloadType: {envelope.get('payloadType')!r}"
        )
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
    except Exception as exc:
        raise MalformedEnvelope(f"payload is not valid base64: {exc}") from exc

    signatures = envelope.get("signatures", [])
    if not isinstance(signatures, list):
        raise MalformedEnvelope("envelope signatures must be a list")

    ed_keys, pq_keys = _build_key_maps(public_key, mldsa_public_key, key_ring)
    basis, ed_kid, pq_kid, profile = _verify_dsse_signatures(
        PAYLOAD_TYPE, payload, signatures, ed_keys, pq_keys, require_dual
    )

    try:
        payload_dict = json.loads(payload.decode("utf-8"))
        graph = DependencyGraph.from_dict(payload_dict)
    except Exception as exc:
        raise MalformedEnvelope(f"payload is not a valid graph: {exc}") from exc
    if graph.version not in SUPPORTED_VERSIONS:
        raise UnsupportedVersion(
            f"graph schema version {graph.version!r} is not supported"
        )
    if graph.is_expired(now):
        raise ExpiredGraph(
            f"graph {graph.graph_id} expired at {graph.expires_at} (now {now})"
        )
    return VerificationResult(
        signature_basis=basis,
        key_id=ed_kid,
        mldsa_key_id=pq_kid,
        signing_profile=profile,
        graph=graph,
        payload=payload_dict,
    )


def verify_envelope(
    envelope: dict,
    public_key: Ed25519PublicKey,
    now: int | None = None,
    *,
    mldsa_public_key: bytes | None = None,
    key_ring: DualKeyRing | None = None,
    require_dual: bool = False,
) -> DependencyGraph:
    """Verify signature, payload type, schema version, and expiry.

    Returns the graph only when every check passes.
    """
    res = verify_envelope_with_policy(
        envelope,
        public_key,
        now=now,
        mldsa_public_key=mldsa_public_key,
        key_ring=key_ring,
        require_dual=require_dual,
    )
    assert res.graph is not None
    return res.graph


def verify_findings(
    envelope: dict,
    public_key: Ed25519PublicKey | None = None,
    *,
    mldsa_public_key: bytes | None = None,
    key_ring: DualKeyRing | None = None,
    require_dual: bool = False,
) -> VerificationResult:
    """Verify a signed estate findings DSSE envelope and return VerificationResult with signature_basis."""
    if not isinstance(envelope, dict) or "payload" not in envelope:
        raise MalformedEnvelope("envelope is missing its payload")
    if envelope.get("payloadType") != PAYLOAD_TYPE_FINDINGS:
        raise UnsupportedVersion(f"unexpected payloadType: {envelope.get('payloadType')!r}")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
    except Exception as exc:
        raise MalformedEnvelope(f"payload is not valid base64: {exc}") from exc
    signatures = envelope.get("signatures", [])
    if not isinstance(signatures, list):
        raise MalformedEnvelope("envelope signatures must be a list")
    ed_keys, pq_keys = _build_key_maps(public_key, mldsa_public_key, key_ring)
    basis, ed_kid, pq_kid, profile = _verify_dsse_signatures(
        PAYLOAD_TYPE_FINDINGS, payload, signatures, ed_keys, pq_keys, require_dual
    )
    return VerificationResult(
        signature_basis=basis,
        key_id=ed_kid,
        mldsa_key_id=pq_kid,
        signing_profile=profile,
        payload=json.loads(payload.decode("utf-8")),
    )


def verify_worm_chain(
    chain: list[dict[str, Any]],
    public_key: Ed25519PublicKey | None = None,
    *,
    mldsa_public_key: bytes | None = None,
    key_ring: DualKeyRing | None = None,
    require_dual: bool = False,
) -> list[str]:
    """Verify a hash-chained WORM log across mixed legacy single-signed and dual-signed entries."""
    ed_keys, pq_keys = _build_key_maps(public_key, mldsa_public_key, key_ring)
    prev = WORM_GENESIS_HASH
    bases: list[str] = []
    for entry in chain:
        if entry.get("prev_hash") != prev:
            raise MalformedEnvelope(f"worm prev_hash mismatch at seq {entry.get('seq')}")
        expected = compute_worm_entry_hash(
            int(entry["seq"]),
            int(entry["timestamp"]),
            str(entry["event_type"]),
            str(entry["prev_hash"]),
            entry["payload"],
        )
        if expected != entry.get("entry_hash"):
            raise MalformedEnvelope(f"worm entry_hash mismatch at seq {entry.get('seq')}")
        msg = expected.encode("ascii")
        profile = str((entry.get("payload") or {}).get("signing_profile") or entry.get("signing_profile") or "")
        if not profile:
            kid = entry.get("key_id", "")
            pub = ed_keys.get(kid)
            if pub is None:
                raise BadSignature(f"unknown key_id {kid!r}", SIGNATURE_BASIS_SINGLE_INVALID)
            try:
                pub.verify(base64.b64decode(entry["signature"]), msg)
            except Exception as exc:
                raise BadSignature("worm Ed25519 signature invalid", SIGNATURE_BASIS_SINGLE_INVALID) from exc
            if require_dual:
                raise BadSignature("require_dual policy rejects legacy WORM entry", SIGNATURE_BASIS_DUAL_REQUIRED)
            bases.append(SIGNATURE_BASIS_SINGLE_VERIFIED)
        elif profile == SIGNING_PROFILE_DUAL:
            ed_kid = entry.get("key_id", "")
            ed_sig = entry.get("signature", "")
            pq_kid = entry.get("mldsa_key_id", "")
            pq_sig = entry.get("mldsa_signature", "")
            if not ed_kid or not ed_sig:
                raise BadSignature("missing Ed25519 signature in dual WORM entry", SIGNATURE_BASIS_DUAL_MISSING_ED25519)
            if not pq_kid or not pq_sig:
                raise BadSignature("missing ML-DSA-65 signature in dual WORM entry", SIGNATURE_BASIS_DUAL_MISSING_MLDSA)
            pub = ed_keys.get(ed_kid)
            if pub is None:
                raise BadSignature("unknown Ed25519 key in dual WORM entry", SIGNATURE_BASIS_DUAL_INVALID_ED25519)
            try:
                pub.verify(base64.b64decode(ed_sig), msg)
            except Exception as exc:
                raise BadSignature("invalid Ed25519 signature in dual WORM entry", SIGNATURE_BASIS_DUAL_INVALID_ED25519) from exc
            pq_pub = pq_keys.get(pq_kid)
            if pq_pub is None or not ML_DSA_65.verify(pq_pub, msg, base64.b64decode(pq_sig), ctx=b""):
                raise BadSignature("invalid ML-DSA-65 signature in dual WORM entry", SIGNATURE_BASIS_DUAL_INVALID_MLDSA)
            bases.append(SIGNATURE_BASIS_DUAL_VERIFIED)
        else:
            raise BadSignature(f"unsupported signing_profile {profile!r}", SIGNATURE_BASIS_UNSUPPORTED_PROFILE)
        prev = expected
    return bases


def service_egress(graph: DependencyGraph, service_id: str) -> list[str]:
    """The verified egress set for one service: sorted network targets."""
    return sorted(
        {e.target for e in graph.network_edges() if e.source == service_id}
    )


def arming_gate(
    graph: DependencyGraph,
    service_id: str,
    declared: DeclaredModel,
    now: int | None = None,
) -> dict:
    """May a surgical shield arm for this service on this graph?

    Allow requires: the graph is unexpired, the service is known, and
    every observed egress of the service is in the signed-off declared
    set. An observed-but-undeclared flow denies the gate — not because
    the flow is necessarily bad, but because nobody has signed it yet.
    Nothing auto-promotes.
    """
    now = int(now if now is not None else time.time())
    reasons: list[str] = []
    if graph.is_expired(now):
        reasons.append(f"graph expired at {graph.expires_at}")
        return {"decision": "deny", "service": service_id, "reasons": reasons}
    if graph.node(service_id) is None:
        reasons.append(f"service {service_id!r} is not in the graph")
        return {"decision": "deny", "service": service_id, "reasons": reasons}
    approved = declared.targets_of(service_id)
    undeclared = [
        t for t in service_egress(graph, service_id) if t not in approved
    ]
    for target in undeclared:
        reasons.append(
            f"observed egress to {target!r} is not in the signed-off "
            "declared set; a human must review and sign before arming"
        )
    if reasons:
        return {"decision": "deny", "service": service_id, "reasons": reasons}
    return {
        "decision": "allow",
        "service": service_id,
        "reasons": ["all observed egress is in the signed-off declared set"],
    }
