"""Post-quantum dual-signing (Ed25519 + FIPS 204 ML-DSA-65) acceptance tests for G1-Manifest."""

import base64
import hashlib

import pytest
from dilithium_py.ml_dsa import ML_DSA_65

from estate_graph.model import DependencyGraph, ServiceNode
from estate_graph.sign import (
    ALG_ED25519,
    ALG_ML_DSA_65,
    SIGNATURE_BASIS_DUAL_INVALID_ED25519,
    SIGNATURE_BASIS_DUAL_INVALID_MLDSA,
    SIGNATURE_BASIS_DUAL_MISSING_MLDSA,
    SIGNATURE_BASIS_DUAL_REQUIRED,
    SIGNATURE_BASIS_DUAL_VERIFIED,
    SIGNATURE_BASIS_SINGLE_VERIFIED,
    SIGNING_PROFILE_DUAL,
    DualKeyRing,
    _pae,
    append_worm_entry,
    generate_keypair,
    load_mldsa65_private_key,
    load_mldsa65_public_key,
    load_private_key,
    load_public_key,
    sign_findings,
    sign_graph,
)
from estate_graph.verify import (
    BadSignature,
    verify_envelope_with_policy,
    verify_findings,
    verify_worm_chain,
)


def _sample_graph() -> DependencyGraph:
    return DependencyGraph(
        graph_id="graph-pq-1",
        producer="manifest-test",
        issued_at=1_800_000_000,
        expires_at=1_800_086_400,
        nodes=[ServiceNode(id="svc-api", kind="service", substrate="kubernetes")],
        edges=[],
    )


def test_step0_golden_vector_fips204():
    seed = bytes(range(32))
    pk, sk = ML_DSA_65.key_derive(seed)
    assert len(pk) == 1952
    assert len(sk) == 4032
    assert hashlib.sha256(pk).hexdigest() == "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"

    pae = _pae(
        "application/vnd.g1163rt.dual-signing-vector.v1+json",
        b'{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}',
    )
    sig = ML_DSA_65.sign(sk, pae, ctx=b"", deterministic=True)
    assert len(sig) == 3309
    assert hashlib.sha256(sig).hexdigest() == "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
    assert ML_DSA_65.verify(pk, pae, sig, ctx=b"")
    assert not ML_DSA_65.verify(pk, pae, sig, ctx=b"non-empty")


def test_manifest_dual_signing_all_acceptance_criteria(tmp_path):
    # generate_keypair creates companion FIPS 204 ML-DSA-65 keypair alongside Ed25519
    priv_path, pub_path = generate_keypair(tmp_path)
    ed_priv = load_private_key(priv_path)
    ed_pub = load_public_key(pub_path)
    pq_priv = load_mldsa65_private_key(tmp_path / "mldsa65_private.key")
    pq_pub = load_mldsa65_public_key(tmp_path / "mldsa65_public.key")

    # 1. Dual-signed estate graph verifies at dual-verified
    g = _sample_graph()
    env_dual = sign_graph(g, ed_priv, mldsa_private_key=pq_priv, mldsa_public_key=pq_pub)
    assert g.signing_profile == SIGNING_PROFILE_DUAL
    assert len(env_dual["signatures"]) == 2
    assert env_dual["signatures"][0]["alg"] == ALG_ED25519
    assert env_dual["signatures"][1]["alg"] == ALG_ML_DSA_65
    res = verify_envelope_with_policy(
        env_dual, ed_pub, now=1_800_000_100, mldsa_public_key=pq_pub, require_dual=True
    )
    assert res.signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED
    assert res.graph is not None and res.graph.graph_id == "graph-pq-1"

    # Dual-signed findings verify at dual-verified
    f_env = sign_findings({"finding_id": "f-1", "severity": "HIGH"}, ed_priv, mldsa_private_key=pq_priv, mldsa_public_key=pq_pub)
    f_res = verify_findings(f_env, ed_pub, mldsa_public_key=pq_pub, require_dual=True)
    assert f_res.signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED

    # 2. Tampering with Ed25519 signature fails
    t_ed = {**env_dual, "signatures": [dict(s) for s in env_dual["signatures"]]}
    raw_ed = bytearray(base64.b64decode(t_ed["signatures"][0]["sig"]))
    raw_ed[0] ^= 0x01
    t_ed["signatures"][0]["sig"] = base64.b64encode(bytes(raw_ed)).decode("ascii")
    with pytest.raises(BadSignature) as exc_ed:
        verify_envelope_with_policy(t_ed, ed_pub, now=1_800_000_100, mldsa_public_key=pq_pub)
    assert exc_ed.value.signature_basis == SIGNATURE_BASIS_DUAL_INVALID_ED25519

    # 3. Tampering with ML-DSA-65 signature fails
    t_pq = {**env_dual, "signatures": [dict(s) for s in env_dual["signatures"]]}
    raw_pq = bytearray(base64.b64decode(t_pq["signatures"][1]["sig"]))
    raw_pq[0] ^= 0x01
    t_pq["signatures"][1]["sig"] = base64.b64encode(bytes(raw_pq)).decode("ascii")
    with pytest.raises(BadSignature) as exc_pq:
        verify_envelope_with_policy(t_pq, ed_pub, now=1_800_000_100, mldsa_public_key=pq_pub)
    assert exc_pq.value.signature_basis == SIGNATURE_BASIS_DUAL_INVALID_MLDSA

    # 4. Artifact claiming dual but missing ML-DSA-65 fails closed
    missing_pq = {**env_dual, "signatures": [env_dual["signatures"][0]]}
    with pytest.raises(BadSignature) as exc_miss:
        verify_envelope_with_policy(missing_pq, ed_pub, now=1_800_000_100, mldsa_public_key=pq_pub)
    assert exc_miss.value.signature_basis == SIGNATURE_BASIS_DUAL_MISSING_MLDSA

    # 5. Legacy single-signed graph verifies at single-verified
    g_legacy = _sample_graph()
    env_legacy = sign_graph(g_legacy, ed_priv)
    res_legacy = verify_envelope_with_policy(env_legacy, ed_pub, now=1_800_000_100)
    assert res_legacy.signature_basis == SIGNATURE_BASIS_SINGLE_VERIFIED

    # 6. With require_dual=True, legacy single-signed graph is rejected
    with pytest.raises(BadSignature) as exc_req:
        verify_envelope_with_policy(env_legacy, ed_pub, now=1_800_000_100, require_dual=True)
    assert exc_req.value.signature_basis == SIGNATURE_BASIS_DUAL_REQUIRED

    # 7. Overlapping dual keypair rotation keeps pre-rotation & post-rotation graphs verifying
    kr = DualKeyRing.generate()
    env_pre = sign_graph(_sample_graph(), kr.ed_private, mldsa_private_key=kr.mldsa_private, mldsa_public_key=kr.mldsa_public)
    kr.rotate()
    env_post = sign_graph(_sample_graph(), kr.ed_private, mldsa_private_key=kr.mldsa_private, mldsa_public_key=kr.mldsa_public)
    assert verify_envelope_with_policy(env_pre, now=1_800_000_100, key_ring=kr, require_dual=True).signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED
    assert verify_envelope_with_policy(env_post, now=1_800_000_100, key_ring=kr, require_dual=True).signature_basis == SIGNATURE_BASIS_DUAL_VERIFIED
    assert len(kr.public_keys_schema()["keys"]) == 4

    # 8. Mixed legacy + dual WORM chain verifies end-to-end
    chain: list[dict] = []
    append_worm_entry(chain, "graph.signed.legacy", {"graph_id": "g1"}, kr.ed_private, now=1_800_000_001)
    append_worm_entry(chain, "graph.signed.dual", {"graph_id": "g2"}, kr.ed_private, mldsa_private_key=kr.mldsa_private, mldsa_public_key=kr.mldsa_public, now=1_800_000_002)
    bases = verify_worm_chain(chain, key_ring=kr, require_dual=False)
    assert bases == [SIGNATURE_BASIS_SINGLE_VERIFIED, SIGNATURE_BASIS_DUAL_VERIFIED]
    with pytest.raises(BadSignature) as exc_worm:
        verify_worm_chain(chain, key_ring=kr, require_dual=True)
    assert exc_worm.value.signature_basis == SIGNATURE_BASIS_DUAL_REQUIRED
