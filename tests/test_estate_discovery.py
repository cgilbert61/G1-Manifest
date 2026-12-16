"""Tests for Retrofit Order — Manifest: Estate Discovery.

Covers:
1. Missing / empty descriptor directory -> 100% identical behavior and outputs.
2. Valid descriptor with live estate -> offered as declaration/scope source in
   CLI & dashboard, standard reconcile + DSSEv1 Ed25519 signed witness labeled
   with estate_id and claim_origin="generated".
3. Stale (down), malformed, missing-field, missing-file, and truth-containing
   descriptors -> silently treated as absent with zero errors or crashes.
4. Generated claim set invariant -> declared.json claims never become
   FlowObservation or Edge evidence.
5. No-transmission invariant -> descriptor fields/paths never appear in
   downstream destination export payloads.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from estate_graph.cli import DEMO_DIR, DEMO_ISSUED_AT, build_graph, main
from estate_graph.destinations import DestinationStateStore, ExportEngine, create_adapter
from estate_graph.discovery import (
    EstateDescriptor,
    discover_estates,
    filter_observations_by_scope,
    find_estate,
    load_scope,
)
from estate_graph.model import DependencyGraph
from estate_graph.reconcile import reconcile
from estate_graph.render import render_html
from estate_graph.serve import render_index, serve_views
from estate_graph.sign import (
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_graph,
)
from estate_graph.sources.declared import load_declared
from estate_graph.verify import verify_envelope

NOW = 1795716000


def _make_valid_estate(
    tmp_path: Path,
    *,
    estate_id: str = "fin-med-01",
    include_scope_flowlogs: bool = True,
    scope_services: list[str] | None = None,
    extra_descriptor_fields: dict | None = None,
) -> tuple[Path, Path, dict]:
    """Create a synthetic estate directory + descriptor under tmp_path."""
    estates_dir = tmp_path / "estates"
    estates_dir.mkdir(parents=True, exist_ok=True)
    estate_dir = tmp_path / "estate_data" / estate_id
    estate_dir.mkdir(parents=True, exist_ok=True)

    declared_data = {
        "services": [
            {
                "service_id": "checkout-api",
                "substrate": "aws",
                "addresses": ["10.10.0.10"],
                "allowed_egress_services": ["payments-api", "audit-sink"],
            },
            {
                "service_id": "payments-api",
                "substrate": "aws",
                "addresses": ["10.10.0.20"],
                "allowed_egress_services": ["ledger-db"],
            },
            {
                "service_id": "ledger-db",
                "substrate": "aws",
                "addresses": ["10.10.0.30"],
                "allowed_egress_services": [],
            },
            {
                "service_id": "audit-sink",
                "substrate": "aws",
                "addresses": ["10.10.0.40"],
                "allowed_egress_services": [],
            },
        ]
    }
    declared_path = estate_dir / "declared.json"
    declared_path.write_text(json.dumps(declared_data, indent=2), encoding="utf-8")

    flowlog_path = estate_dir / "vpc_flows.txt"
    flowlog_path.write_text(
        "version account-id interface-id srcaddr dstaddr srcport dstport "
        "protocol packets bytes start end action log-status\n"
        # Confirmed: checkout-api -> payments-api
        "2 111111111111 eni-1 10.10.0.10 10.10.0.20 51000 8443 6 10 4096 1795700000 1795700060 ACCEPT OK\n"
        "2 111111111111 eni-1 10.10.0.10 10.10.0.20 51001 8443 6 12 4096 1795700100 1795700160 ACCEPT OK\n"
        # Undeclared external: checkout-api -> 203.0.113.99
        "2 111111111111 eni-1 10.10.0.10 203.0.113.99 51002 443 6 2 512 1795700200 1795700260 ACCEPT OK\n"
        # Out-of-scope unrelated flow: 192.0.2.5 -> 192.0.2.6
        "2 111111111111 eni-2 192.0.2.5 192.0.2.6 52000 443 6 5 1024 1795700300 1795700360 ACCEPT OK\n",
        encoding="utf-8",
    )

    scope_data: dict = {
        "services": scope_services
        if scope_services is not None
        else ["checkout-api", "payments-api", "ledger-db", "audit-sink"],
        "time_window": {"start": 1795699000, "end": 1795710000},
    }
    if include_scope_flowlogs:
        scope_data["flowlogs"] = ["vpc_flows.txt"]
    scope_path = estate_dir / "scope.json"
    scope_path.write_text(json.dumps(scope_data, indent=2), encoding="utf-8")

    descriptor = {
        "estate_id": estate_id,
        "size": "medium",
        "industry": "fintech",
        "seed_label": "seed-42-q4",
        "epoch": 1795700000,
        "estate_dir": str(estate_dir),
        "declared_path": str(declared_path),
        "scope_path": str(scope_path),
        "profiles": ["aws-vpc", "http://127.0.0.1:19999/health"],
        "up_at": "2026-12-13T18:00:00Z",
    }
    if extra_descriptor_fields:
        descriptor.update(extra_descriptor_fields)

    desc_file = estates_dir / f"{estate_id}.json"
    desc_file.write_text(json.dumps(descriptor, indent=2), encoding="utf-8")
    return estates_dir, estate_dir, descriptor


# --- 1. Missing / empty descriptor dir -> byte-identical behavior -----------


def test_absent_or_empty_estates_dir_preserves_identical_behavior(tmp_path):
    missing_dir = tmp_path / "does_not_exist"
    empty_dir = tmp_path / "empty_estates"
    empty_dir.mkdir()

    assert discover_estates(missing_dir) == []
    assert discover_estates(empty_dir) == []
    assert find_estate("any-id", missing_dir) is None

    # Normal build / reconcile / render are untouched and omit estate fields.
    graph, declared = build_graph(
        DEMO_DIR / "declared_model.json",
        [DEMO_DIR / "vpc_flow_logs.txt"],
        issued_at=DEMO_ISSUED_AT,
    )
    gdict = graph.to_dict()
    assert "estate_id" not in gdict
    assert "claim_origin" not in gdict
    report = reconcile(graph, declared)
    assert "estate_id" not in report
    assert "claim_origin" not in report

    # Dashboard HTML with missing vs empty estates dir is identical and has no selector.
    views_dir = tmp_path / "views"
    views_dir.mkdir()
    html_missing = render_index(views_dir, tmp_path / "keys", estates_dir=missing_dir)
    html_empty = render_index(views_dir, tmp_path / "keys", estates_dir=empty_dir)
    assert html_missing == html_empty
    assert 'id="e-estate"' not in html_missing


# --- 2. Valid descriptor + live estate -> CLI, reconcile, signed witness ----


def test_valid_live_estate_discovery_cli_reconcile_and_signed_witness(
    tmp_path, monkeypatch
):
    estates_dir, _estate_dir, _desc = _make_valid_estate(tmp_path)
    monkeypatch.setenv("G1_ESTATES_DIR", str(estates_dir))
    # Mock liveness as live
    live = discover_estates(estates_dir, liveness_checker=lambda _d, _t: True)
    assert len(live) == 1
    est = live[0]
    assert est.estate_id == "fin-med-01"
    assert est.industry == "fintech"
    assert est.size == "medium"

    # Build graph using discovered estate (declared.json + scope.json)
    graph, declared = build_graph(None, issued_at=NOW, estate=est)
    assert graph.estate_id == "fin-med-01"
    assert graph.claim_origin == "generated"
    assert graph.graph_id == "estate-graph:fin-med-01"
    assert declared.claim_origin == "generated"
    assert declared.estate_id == "fin-med-01"

    # Out-of-scope 192.0.2.5 -> 192.0.2.6 was filtered out by scope.json!
    edge_pairs = {e.pair() for e in graph.edges}
    assert ("checkout-api", "payments-api") in edge_pairs
    assert ("checkout-api", "ip:203.0.113.99") in edge_pairs
    assert ("ip:192.0.2.5", "ip:192.0.2.6") not in edge_pairs

    # Reconcile carries estate_id + generated claim provenance
    report = reconcile(graph, declared)
    assert report["estate_id"] == "fin-med-01"
    assert report["claim_origin"] == "generated"
    assert report["summary"]["confirmed"] == 1
    assert report["summary"]["observed_undeclared"] == 1
    assert report["summary"]["declared_unobserved"] == 2

    # Sign & verify with DSSEv1 Ed25519 (unchanged verification semantics)
    priv_path, pub_path = generate_keypair(tmp_path / "keys")
    envelope = sign_graph(graph, load_private_key(priv_path), ttl_seconds=86400)
    verified = verify_envelope(envelope, load_public_key(pub_path), now=NOW + 60)
    assert verified.estate_id == "fin-med-01"
    assert verified.claim_origin == "generated"

    # Rendered HTML witness visibly labels estate_id and generated claims
    witness_html = render_html(
        verified,
        reconcile_report=report,
        verification={"status": "verified", "keyid": envelope["signatures"][0]["keyid"]},
    )
    assert "fin-med-01" in witness_html
    assert "claims: generated" in witness_html
    assert "VERIFIED" in witness_html


def test_cli_build_and_reconcile_with_estate_flag(tmp_path, monkeypatch, capsys):
    estates_dir, _estate_dir, _desc = _make_valid_estate(tmp_path, estate_id="cli-est-01")
    # Remove network endpoint so default liveness passes locally
    desc_path = estates_dir / "cli-est-01.json"
    d = json.loads(desc_path.read_text(encoding="utf-8"))
    d["profiles"] = ["local-vpc"]
    desc_path.write_text(json.dumps(d), encoding="utf-8")

    monkeypatch.setenv("G1_ESTATES_DIR", str(estates_dir))
    assert main(["estates"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [e["estate_id"] for e in listed] == ["cli-est-01"]

    graph_out = tmp_path / "cli_graph.json"
    assert main(["build", "--estate", "cli-est-01", "--out", str(graph_out)]) == 0
    g = DependencyGraph.from_dict(json.loads(graph_out.read_text(encoding="utf-8")))
    assert g.estate_id == "cli-est-01"
    assert g.claim_origin == "generated"

    capsys.readouterr()
    assert main(["reconcile", "--estate", "cli-est-01", "--graph", str(graph_out)]) == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["estate_id"] == "cli-est-01"
    assert rec["claim_origin"] == "generated"


# --- 3. Stale, corrupt, malformed, missing-file, truth-bearing -> absent ----


def test_stale_corrupt_malformed_and_truth_descriptors_silently_absent(tmp_path):
    estates_dir, _estate_dir, _desc = _make_valid_estate(tmp_path, estate_id="stale-01")

    # Corrupt JSON
    (estates_dir / "corrupt.json").write_text("{not valid json", encoding="utf-8")

    # Missing required fields
    (estates_dir / "missing_fields.json").write_text(
        json.dumps({"estate_id": "incomplete", "size": "small"}), encoding="utf-8"
    )

    # Missing referenced declared.json / scope.json
    missing_ref = json.loads((estates_dir / "stale-01.json").read_text(encoding="utf-8"))
    missing_ref["estate_id"] = "missing-files"
    missing_ref["declared_path"] = str(tmp_path / "nonexistent_declared.json")
    (estates_dir / "missing_files.json").write_text(
        json.dumps(missing_ref), encoding="utf-8"
    )

    # Contains forbidden ground-truth data -> MUST be rejected
    with_truth = json.loads((estates_dir / "stale-01.json").read_text(encoding="utf-8"))
    with_truth["estate_id"] = "has-truth"
    with_truth["ground_truth"] = {"expected_findings": ["x"]}
    (estates_dir / "has_truth.json").write_text(json.dumps(with_truth), encoding="utf-8")

    # Liveness returns False (stale/down estate) -> everything silently absent
    assert discover_estates(estates_dir, liveness_checker=lambda _d, _t: False) == []

    # Even if liveness raises an exception, discover_estates never propagates it
    def _boom(_d, _t):
        raise RuntimeError("socket failure")

    assert discover_estates(estates_dir, liveness_checker=_boom) == []

    # Even when liveness is True, ONLY stale-01 (valid) passes; corrupt/missing/truth are rejected
    found = discover_estates(estates_dir, liveness_checker=lambda _d, _t: True)
    assert [e.estate_id for e in found] == ["stale-01"]


# --- 4. Generated claim set invariant (claims never become evidence) --------


def test_generated_declared_claims_never_become_evidence_edges(tmp_path):
    estates_dir, _estate_dir, _desc = _make_valid_estate(
        tmp_path, estate_id="claim-only-01", include_scope_flowlogs=False
    )
    est = discover_estates(estates_dir, liveness_checker=lambda _d, _t: True)[0]

    # Build with NO observations (only declared.json + scope.json)
    graph, declared = build_graph(None, issued_at=NOW, estate=est)
    # Nodes exist as declared claims tagged with claim_origin="generated"
    assert len(graph.nodes) == 4
    assert all(n.labels.get("claim_origin") == "generated" for n in graph.nodes)
    assert all(n.labels.get("estate_id") == "claim-only-01" for n in graph.nodes)
    # CRITICAL INVARIANT: zero Evidence / Edge records created from declared.json!
    assert graph.edges == []

    report = reconcile(graph, declared)
    assert report["summary"]["confirmed"] == 0
    assert report["summary"]["observed_undeclared"] == 0
    assert report["summary"]["declared_unobserved"] == 3

    witness = render_html(graph, reconcile_report=report)
    assert "declared_unobserved" in witness
    assert 'class="ev-count num">0</td>' in witness


# --- 5. No-transmission invariant (destinations never see descriptor data) --


def test_no_descriptor_fields_transmitted_to_downstream_destinations(tmp_path):
    estates_dir, estate_dir, desc = _make_valid_estate(tmp_path, estate_id="notx-01")
    est = discover_estates(estates_dir, liveness_checker=lambda _d, _t: True)[0]
    graph, declared = build_graph(None, issued_at=NOW, estate=est)

    # Even if someone injected descriptor keys into node labels, ExportEngine strips them.
    graph.nodes[0].labels["estate_dir"] = str(estate_dir)
    graph.nodes[0].labels["declared_path"] = desc["declared_path"]
    graph.nodes[0].labels["scope_path"] = desc["scope_path"]
    graph.nodes[0].labels["seed_label"] = desc["seed_label"]

    priv_path, pub_path = generate_keypair(tmp_path / "keys")
    envelope = sign_graph(graph, load_private_key(priv_path), ttl_seconds=86400)

    captured_payloads: list[str] = []

    def fake_http_send(url: str, payload: bytes, headers: dict):
        captured_payloads.append(payload.decode("utf-8"))
        return 200, '{"ok": true}'

    adapter = create_adapter(
        {
            "id": "sink-1",
            "system": "webhook",
            "endpoint": "https://sink.example/ingest",
            "mode": "full",
            "enabled": True,
        },
        http_send=fake_http_send,
    )
    engine = ExportEngine(state_store=DestinationStateStore(tmp_path / "dstate.json"))
    res = engine.export_envelope(
        envelope, load_public_key(pub_path), [adapter], declared=declared, now=NOW + 60
    )
    assert res["ok"] is True
    assert len(captured_payloads) >= 1
    combined = "\n".join(captured_payloads)
    for forbidden in (
        "estate_dir",
        "declared_path",
        "scope_path",
        "seed_label",
        "seed-42-q4",
        str(estate_dir),
    ):
        assert forbidden not in combined


# --- 6. Dashboard integration (RBAC respected, optional selector) -----------


def test_dashboard_offers_live_estate_and_runs_scan(tmp_path):
    estates_dir, _estate_dir, _desc = _make_valid_estate(tmp_path, estate_id="dash-est-01")
    views_dir = tmp_path / "views"
    keys_dir = tmp_path / "keys"

    server = serve_views(
        views_dir,
        host="127.0.0.1",
        port=0,
        keys_dir=keys_dir,
        require_auth=False,
        estates_dir=estates_dir,
        liveness_checker=lambda _d, _t: True,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
            page = resp.read().decode("utf-8")
            assert 'id="e-estate"' in page
            assert "dash-est-01" in page
            assert "claims: generated" in page
            # Never leak host filesystem paths in dashboard HTML
            assert str(estates_dir) not in page

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/estates") as resp:
            data = json.loads(resp.read())
            assert data["ok"] is True
            assert [e["estate_id"] for e in data["estates"]] == ["dash-est-01"]
            assert "declared_path" not in data["estates"][0]
            assert "estate_dir" not in data["estates"][0]

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/scan/estate",
            data=json.dumps(
                {"estate_id": "dash-est-01", "name": "dash_est_view", "sign": True}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            res = json.loads(resp.read())
            assert res["ok"] is True
            assert res["estate_id"] == "dash-est-01"
            assert res["claim_origin"] == "generated"
            assert res["status"] == "verified"
            assert res["summary"]["confirmed"] == 1
            assert res["summary"]["observed_undeclared"] == 1

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/dash_est_view.html") as resp:
            witness = resp.read().decode("utf-8")
            assert "dash-est-01" in witness
            assert "claims: generated" in witness
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_estates_endpoint_enforces_auth(tmp_path):
    estates_dir, _estate_dir, _desc = _make_valid_estate(tmp_path, estate_id="auth-est-01")
    server = serve_views(
        tmp_path / "views",
        host="127.0.0.1",
        port=0,
        keys_dir=tmp_path / "keys",
        require_auth=True,
        estates_dir=estates_dir,
        liveness_checker=lambda _d, _t: True,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/estates")
            raise AssertionError("expected 401 on unauthenticated /api/estates")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
    finally:
        server.shutdown()
        server.server_close()
