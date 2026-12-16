"""Deterministic Fortune 500 enterprise estate generator for G1-Atlas.

Generates multi-region, multi-cloud, multi-layer enterprise dependency graphs
that conform natively to G1-Manifest's DependencyGraph v1.0 schema and
declared_model.json format, with zero runtime dependency on G1-Manifest.
"""

from __future__ import annotations

import copy
import random
import time
from collections import defaultdict
from dataclasses import dataclass, field

from .catalog import (
    BUSINESS_UNIT_TEMPLATES,
    GLOBAL_SITES,
    PRESETS,
    SITE_BY_ID,
    WAN_BACKBONE,
    building_racks,
    site_buildings,
)

DEFAULT_SCENARIOS = {
    "shadow_saas": True,
    "exfil_2am": True,
    "failover_drift": True,
    "stale_legacy": True,
}


@dataclass
class EstateBundle:
    preset: str
    seed: int
    scenarios: dict[str, bool]
    issued_at: int
    graph: dict
    declared: dict
    findings_index: list[dict] = field(default_factory=list)
    generation_ms: float = 0.0


def _make_evidence(
    flow_count: int,
    first_seen: int,
    last_seen: int,
    sources: list[str],
) -> dict:
    return {
        "flow_count": int(flow_count),
        "first_seen": int(first_seen),
        "last_seen": int(last_seen),
        "sources": sorted(set(sources)),
        "window_seconds": max(0, int(last_seen) - int(first_seen)),
    }


def _make_edge(
    source: str,
    target: str,
    *,
    port: int | None = 443,
    protocol: str | None = "tcp",
    layer: str = "network",
    flow_count: int = 10,
    first_seen: int = 0,
    last_seen: int = 0,
    sources: list[str] | None = None,
    low_frequency: bool = False,
) -> dict:
    return {
        "source": source,
        "target": target,
        "port": port,
        "protocol": protocol,
        "layer": layer,
        "low_frequency": bool(low_frequency),
        "evidence": _make_evidence(
            flow_count,
            first_seen,
            last_seen,
            sources or ["vpc-flow-logs"],
        ),
    }


def generate_estate(
    preset: str = "f500",
    seed: int = 42,
    scenarios: dict[str, bool] | None = None,
    issued_at: int | None = None,
) -> EstateBundle:
    """Deterministically generate an F500 enterprise estate + declared model."""
    t0 = time.perf_counter()
    if preset not in PRESETS:
        raise ValueError(f"unknown preset {preset!r}; expected one of {tuple(PRESETS)}")
    target_nodes = int(PRESETS[preset]["target_nodes"])
    active_scenarios = dict(DEFAULT_SCENARIOS)
    if scenarios:
        for k in DEFAULT_SCENARIOS:
            if k in scenarios:
                active_scenarios[k] = bool(scenarios[k])

    rng = random.Random(int(seed))
    now = int(issued_at if issued_at is not None else time.time())
    expires_at = now + 86400

    # External nodes (SaaS, SWIFT, Shadow AI, Rogue Exfil)
    external_specs = [
        ("saas:stripe-payments", "ext-saas-us", "external", "external-saas"),
        ("saas:salesforce-crm", "ext-saas-us", "external", "external-saas"),
        ("saas:snowflake-cloud", "ext-saas-us", "dataset", "external-saas"),
        ("saas:swift-clearing", "ext-swift-eu", "external", "external-saas"),
        ("saas:shadow-llm-api", "ext-saas-us", "external", "external-saas"),
        ("ip:198.51.100.77", "ext-rogue", "external", "external-rogue"),
    ]

    nodes: list[dict] = []
    nodes_by_site_bu: dict[tuple[str, str], list[str]] = defaultdict(list)
    nodes_by_site: dict[str, list[str]] = defaultdict(list)

    for nid, site_id, kind, bu in external_specs:
        s = SITE_BY_ID[site_id]
        nodes.append(
            {
                "id": nid,
                "kind": kind,
                "substrate": s["substrate"],
                "labels": {
                    "region": s["region"],
                    "site": site_id,
                    "site_name": s["name"],
                    "city": s["city"],
                    "country": s["country"],
                    "lat": s["lat"],
                    "lon": s["lon"],
                    "site_type": s["site_type"],
                    "business_unit": bu,
                    "namespace": bu,
                    "tier": "external",
                },
            }
        )
        nodes_by_site[site_id].append(nid)
        nodes_by_site_bu[(site_id, bu)].append(nid)

    # Distribute remaining target_nodes across weighted internal sites
    internal_sites = [s for s in GLOBAL_SITES if s["weight"] > 0]
    total_weight = sum(s["weight"] for s in internal_sites)
    internal_budget = max(len(internal_sites) * 6, target_nodes - len(external_specs))

    allocations: list[tuple[dict, int]] = []
    assigned = 0
    for idx, site in enumerate(internal_sites):
        if idx == len(internal_sites) - 1:
            count = max(6, internal_budget - assigned)
        else:
            count = max(6, round(internal_budget * (site["weight"] / total_weight)))
        allocations.append((site, count))
        assigned += count

    # Server chassis slots available inside a 42U rack (U41-U42 reserved for ToR switches)
    _U_SLOTS = (38, 36, 34, 32, 30, 28, 26, 24, 22, 20, 18, 16, 14, 12, 10, 8, 6, 4, 2)

    node_port: dict[str, int] = {}
    for site, count in allocations:
        sid = site["id"]
        bus = site["business_units"]
        buildings = site_buildings(site)
        # Flatten (building, rack) pairs for deterministic placement across buildings & racks
        rack_slots: list[tuple[dict, dict]] = [
            (b, r) for b in buildings for r in building_racks(b)
        ]
        for i in range(count):
            bu = bus[i % len(bus)]
            templates = BUSINESS_UNIT_TEMPLATES[bu]
            svc_prefix, tier, dport = templates[(i // len(bus)) % len(templates)]
            replica = (i // (len(bus) * len(templates))) + 1
            nid = f"{sid}.{bu}.{svc_prefix}-{replica:03d}"
            kind = "dataset" if tier == "data" and bu == "data-lake-ai" else "service"

            bldg, rack = rack_slots[i % len(rack_slots)]
            slot_idx = (i // len(rack_slots)) % len(_U_SLOTS)
            u_slot = _U_SLOTS[slot_idx]
            u_height = 2
            host_id = f"{bldg['id']}-{rack['id'].lower()}-u{u_slot:02d}"

            nodes.append(
                {
                    "id": nid,
                    "kind": kind,
                    "substrate": site["substrate"],
                    "labels": {
                        "region": site["region"],
                        "site": sid,
                        "site_name": site["name"],
                        "city": site["city"],
                        "country": site["country"],
                        "lat": site["lat"],
                        "lon": site["lon"],
                        "site_type": site["site_type"],
                        "building": bldg["id"],
                        "building_name": bldg["name"],
                        "hall": bldg["hall"],
                        "rack": rack["id"],
                        "rack_row": rack["row"],
                        "u_slot": u_slot,
                        "u_height": u_height,
                        "host": host_id,
                        "business_unit": bu,
                        "namespace": bu,
                        "tier": tier,
                    },
                }
            )
            node_port[nid] = dport
            nodes_by_site[sid].append(nid)
            nodes_by_site_bu[(sid, bu)].append(nid)

    edges: list[dict] = []
    declared_egress: dict[str, set[str]] = defaultdict(set)
    seen_edge_keys: set[tuple] = set()
    findings_index: list[dict] = []

    def add_edge(
        src: str,
        dst: str,
        *,
        port: int | None = None,
        protocol: str | None = "tcp",
        layer: str = "network",
        flow_count: int | None = None,
        sources: list[str] | None = None,
        low_frequency: bool = False,
        declared: bool = True,
        finding_tag: str | None = None,
        severity: str = "medium",
    ) -> None:
        if src == dst:
            return
        p = port if port is not None else node_port.get(dst, 443)
        ek = (src, dst, p, protocol, layer)
        if ek in seen_edge_keys:
            return
        seen_edge_keys.add(ek)
        fc = flow_count if flow_count is not None else rng.randint(15, 420)
        first = now - rng.randint(1800, 86400)
        last = now - rng.randint(0, 600)
        if low_frequency:
            fc = 1
            first = now - 82000
            last = first
        edges.append(
            _make_edge(
                src,
                dst,
                port=p,
                protocol=protocol,
                layer=layer,
                flow_count=fc,
                first_seen=first,
                last_seen=last,
                sources=sources,
                low_frequency=low_frequency,
            )
        )
        if declared and layer == "network":
            declared_egress[src].add(dst)
        elif not declared and layer == "network":
            findings_index.append(
                {
                    "type": "observed_undeclared",
                    "severity": severity,
                    "scenario": finding_tag or "drift",
                    "source": src,
                    "target": dst,
                    "flow_count": fc,
                }
            )

    # 1. Intra-site microservice dependencies (declared & observed)
    for (sid, bu), members in nodes_by_site_bu.items():
        if sid.startswith("ext-"):
            continue
        src_tool = ["hubble"] if SITE_BY_ID[sid]["substrate"] == "kubernetes" else ["vpc-flow-logs"]
        n = len(members)
        for i, src in enumerate(members):
            # Ring + tier fan-out within the business unit
            dst1 = members[(i + 1) % n]
            add_edge(src, dst1, sources=src_tool, declared=True)
            if n > 4 and i % 3 == 0:
                dst2 = members[(i + 3) % n]
                add_edge(src, dst2, sources=src_tool, declared=True)

        # Cross-BU intra-site call to identity-iam if present
        iam_nodes = nodes_by_site_bu.get((sid, "identity-iam"), [])
        if iam_nodes and bu != "identity-iam":
            for src in members[: min(4, len(members))]:
                add_edge(src, iam_nodes[0], port=8443, sources=src_tool, declared=True)

    # 2. Global WAN / Multi-Cloud Backbone flows (declared & observed)
    for src_site, dst_site, bu in WAN_BACKBONE:
        s_nodes = nodes_by_site_bu.get((src_site, bu)) or nodes_by_site.get(src_site, [])
        d_nodes = nodes_by_site_bu.get((dst_site, bu)) or nodes_by_site.get(dst_site, [])
        if not s_nodes or not d_nodes:
            continue
        fan = min(5, len(s_nodes), len(d_nodes))
        for k in range(fan):
            add_edge(
                s_nodes[k],
                d_nodes[k],
                port=443,
                flow_count=rng.randint(250, 4800),
                sources=["vpc-flow-logs", "netflow"],
                declared=True,
            )

    # 3. Approved External SaaS & Clearing Rails (declared)
    for sid in ("nyc-hq", "iad-aws", "lon-hq", "dub-aws", "sin-aws"):
        pay = nodes_by_site_bu.get((sid, "payments-core"), [])
        if pay:
            add_edge(pay[0], "saas:stripe-payments", port=443, flow_count=rng.randint(600, 3200), sources=["vpc-flow-logs"], declared=True)
        if sid in ("lon-hq", "fra-colo", "zrh-colo") and pay:
            add_edge(pay[0], "saas:swift-clearing", port=443, flow_count=rng.randint(90, 600), sources=["netflow"], declared=True)
        edge_svcs = nodes_by_site_bu.get((sid, "customer-edge"), [])
        if edge_svcs:
            add_edge(edge_svcs[0], "saas:salesforce-crm", port=443, flow_count=rng.randint(120, 900), sources=["vpc-flow-logs"], declared=True)

    # 4. Data Lineage layer (Snowflake / Lakehouse derivations)
    for sid in ("iad-aws", "dsm-gcp", "dub-aws", "sin-aws", "tyo-gcp"):
        dl = nodes_by_site_bu.get((sid, "data-lake-ai"), [])
        if dl:
            add_edge(
                dl[0],
                "saas:snowflake-cloud",
                port=None,
                protocol=None,
                layer="lineage",
                flow_count=rng.randint(4, 24),
                sources=["openlineage"],
                declared=False,
            )

    # 5. Rare monthly batch job (low_frequency=True, declared)
    chi_erp = nodes_by_site_bu.get(("chi-hub", "erp-sap"), [])
    dfw_erp = nodes_by_site_bu.get(("dfw-colo", "erp-sap"), [])
    if chi_erp and dfw_erp:
        add_edge(
            chi_erp[0],
            dfw_erp[0],
            port=9000,
            low_frequency=True,
            sources=["netflow"],
            declared=True,
        )

    # 6. Planted Realistic F500 Drift Scenarios
    if active_scenarios.get("exfil_2am"):
        for sid in ("iad-aws", "fra-colo", "sin-aws"):
            pay = nodes_by_site_bu.get((sid, "payments-core"), [])
            if pay:
                add_edge(
                    pay[-1],
                    "ip:198.51.100.77",
                    port=443,
                    flow_count=rng.randint(3, 18),
                    low_frequency=True,
                    sources=["vpc-flow-logs"],
                    declared=False,
                    finding_tag="exfil_2am",
                    severity="high",
                )

    if active_scenarios.get("shadow_saas"):
        for sid in ("nyc-hq", "dsm-gcp", "lon-hq", "tyo-gcp"):
            cand = (
                nodes_by_site_bu.get((sid, "data-lake-ai"))
                or nodes_by_site_bu.get((sid, "corp-workstations"))
                or nodes_by_site.get(sid, [])
            )
            if cand:
                add_edge(
                    cand[0],
                    "saas:shadow-llm-api",
                    port=443,
                    flow_count=rng.randint(45, 310),
                    sources=["hubble", "vpc-flow-logs"],
                    declared=False,
                    finding_tag="shadow_saas",
                    severity="high",
                )

    if active_scenarios.get("failover_drift"):
        # Undeclared cross-region DR failover edges
        for src_site, dst_site in (("iad-aws", "dub-aws"), ("sin-aws", "syd-aws"), ("chi-hub", "zrh-colo")):
            s_n = nodes_by_site.get(src_site, [])
            d_n = nodes_by_site.get(dst_site, [])
            if len(s_n) > 2 and len(d_n) > 2:
                add_edge(
                    s_n[-2],
                    d_n[-2],
                    port=8443,
                    flow_count=rng.randint(80, 450),
                    sources=["vpc-flow-logs"],
                    declared=False,
                    finding_tag="failover_drift",
                    severity="medium",
                )

    if active_scenarios.get("stale_legacy"):
        # Declared-but-unobserved decommissioned legacy links
        for src_site, dst_site in (("dfw-colo", "nyc-hq"), ("ams-azure", "lon-hq"), ("hkg-colo", "sin-aws")):
            s_n = nodes_by_site.get(src_site, [])
            d_n = nodes_by_site.get(dst_site, [])
            if s_n and d_n:
                declared_egress[s_n[0]].add(d_n[-1])
                findings_index.append(
                    {
                        "type": "declared_unobserved",
                        "severity": "low",
                        "scenario": "stale_legacy",
                        "source": s_n[0],
                        "target": d_n[-1],
                        "flow_count": 0,
                    }
                )

    graph_dict = {
        "version": "1.0",
        "graph_id": f"f500-atlas-{preset}-seed{seed}",
        "sequence": 1,
        "producer": "g1-atlas/f500-sim",
        "issued_at": now,
        "expires_at": expires_at,
        "nodes": nodes,
        "edges": edges,
    }

    declared_services = []
    for n in nodes:
        nid = n["id"]
        declared_services.append(
            {
                "service_id": nid,
                "kind": n["kind"],
                "substrate": n["substrate"],
                "labels": n["labels"],
                "allowed_egress_services": sorted(declared_egress.get(nid, ())),
            }
        )
    declared_dict = {
        "services": declared_services,
        "endpoints": {},
    }

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return EstateBundle(
        preset=preset,
        seed=int(seed),
        scenarios=active_scenarios,
        issued_at=now,
        graph=graph_dict,
        declared=declared_dict,
        findings_index=findings_index,
        generation_ms=elapsed_ms,
    )


def build_day2_graph(estate: EstateBundle) -> dict:
    """Create a Day-2 snapshot with 3 realistic planted changes for Manifest Diff View."""
    g2 = copy.deepcopy(estate.graph)
    g2["sequence"] = int(g2.get("sequence", 1)) + 1
    g2["issued_at"] = int(g2["issued_at"]) + 86400
    g2["expires_at"] = int(g2["issued_at"]) + 86400

    # Planted change 1: add a new undeclared AI shadow service in Ashburn
    s = SITE_BY_ID["iad-aws"]
    new_node_id = "iad-aws.data-lake-ai.shadow-agent-001"
    g2["nodes"].append(
        {
            "id": new_node_id,
            "kind": "service",
            "substrate": s["substrate"],
            "labels": {
                "region": s["region"],
                "site": "iad-aws",
                "site_name": s["name"],
                "city": s["city"],
                "country": s["country"],
                "lat": s["lat"],
                "lon": s["lon"],
                "site_type": s["site_type"],
                "business_unit": "data-lake-ai",
                "namespace": "data-lake-ai",
                "tier": "ml",
            },
        }
    )
    g2["edges"].append(
        _make_edge(
            new_node_id,
            "saas:shadow-llm-api",
            port=443,
            flow_count=92,
            first_seen=g2["issued_at"] - 900,
            last_seen=g2["issued_at"],
            sources=["vpc-flow-logs"],
        )
    )
    # Planted change 2: bump traffic on first edge
    if g2["edges"]:
        g2["edges"][0]["evidence"]["flow_count"] += 150
        g2["edges"][0]["evidence"]["last_seen"] = g2["issued_at"]
    return g2


def build_globe_summary(estate: EstateBundle) -> dict:
    """Roll up the enterprise estate into 3D globe locations and inter-site arcs."""
    node_site: dict[str, str] = {}
    site_counts: dict[str, int] = defaultdict(int)
    site_bus: dict[str, set[str]] = defaultdict(set)
    site_findings: dict[str, int] = defaultdict(int)

    for n in estate.graph["nodes"]:
        sid = n["labels"]["site"]
        node_site[n["id"]] = sid
        site_counts[sid] += 1
        site_bus[sid].add(n["labels"]["business_unit"])

    undeclared_pairs = {
        (f["source"], f["target"]): f["severity"]
        for f in estate.findings_index
        if f["type"] == "observed_undeclared"
    }
    for f in estate.findings_index:
        s_sid = node_site.get(f["source"])
        t_sid = node_site.get(f["target"])
        if s_sid:
            site_findings[s_sid] += 1
        if t_sid and t_sid != s_sid:
            site_findings[t_sid] += 1

    arcs_acc: dict[tuple[str, str], dict] = {}
    for e in estate.graph["edges"]:
        s_sid = node_site.get(e["source"])
        t_sid = node_site.get(e["target"])
        if not s_sid or not t_sid or s_sid == t_sid:
            continue
        key = (s_sid, t_sid)
        acc = arcs_acc.get(key)
        if acc is None:
            src_s = SITE_BY_ID[s_sid]
            dst_s = SITE_BY_ID[t_sid]
            acc = {
                "source_site": s_sid,
                "target_site": t_sid,
                "source_name": src_s["name"],
                "target_name": dst_s["name"],
                "startLat": src_s["lat"],
                "startLng": src_s["lon"],
                "endLat": dst_s["lat"],
                "endLng": dst_s["lon"],
                "flow_count": 0,
                "edge_count": 0,
                "status": "confirmed",
            }
            arcs_acc[key] = acc
        acc["flow_count"] += int(e["evidence"]["flow_count"])
        acc["edge_count"] += 1
        sev = undeclared_pairs.get((e["source"], e["target"]))
        if sev == "high":
            acc["status"] = "high_risk"
        elif sev == "medium" and acc["status"] != "high_risk":
            acc["status"] = "drift"
        elif e.get("low_frequency") and acc["status"] == "confirmed":
            acc["status"] = "low_frequency"

    points = []
    for s in GLOBAL_SITES:
        sid = s["id"]
        points.append(
            {
                "id": sid,
                "name": s["name"],
                "city": s["city"],
                "country": s["country"],
                "region": s["region"],
                "lat": s["lat"],
                "lng": s["lon"],
                "site_type": s["site_type"],
                "substrate": s["substrate"],
                "node_count": site_counts.get(sid, 0),
                "finding_count": site_findings.get(sid, 0),
                "business_units": sorted(site_bus.get(sid, ())),
            }
        )

    return {
        "preset": estate.preset,
        "seed": estate.seed,
        "scenarios": estate.scenarios,
        "graph_id": estate.graph["graph_id"],
        "generation_ms": estate.generation_ms,
        "kpis": {
            "total_nodes": len(estate.graph["nodes"]),
            "total_edges": len(estate.graph["edges"]),
            "total_sites": len(points),
            "inter_site_arcs": len(arcs_acc),
            "total_findings": len(estate.findings_index),
            "high_severity_findings": sum(
                1 for f in estate.findings_index if f["severity"] == "high"
            ),
        },
        "points": points,
        "arcs": list(arcs_acc.values()),
    }


def build_site_detail(
    estate: EstateBundle,
    site_id: str,
    business_unit: str | None = None,
) -> dict:
    """Drill-down summary for a clicked location on the 3D globe."""
    if site_id not in SITE_BY_ID:
        raise KeyError(f"unknown site {site_id!r}")
    site = SITE_BY_ID[site_id]

    site_nodes = [
        n for n in estate.graph["nodes"] if n["labels"]["site"] == site_id
    ]
    site_node_ids = {n["id"] for n in site_nodes}
    bu_counts: dict[str, int] = defaultdict(int)
    for n in site_nodes:
        bu_counts[n["labels"]["business_unit"]] += 1

    filtered_nodes = (
        [n for n in site_nodes if n["labels"]["business_unit"] == business_unit]
        if business_unit
        else site_nodes
    )
    filtered_ids = {n["id"] for n in filtered_nodes}

    node_site = {n["id"]: n["labels"]["site"] for n in estate.graph["nodes"]}
    cross_site_flows: dict[tuple[str, str], int] = defaultdict(int)
    sample_edges: list[dict] = []
    for e in estate.graph["edges"]:
        in_src = e["source"] in filtered_ids
        in_dst = e["target"] in filtered_ids
        if not (in_src or in_dst):
            continue
        s_sid = node_site.get(e["source"], "unknown")
        t_sid = node_site.get(e["target"], "unknown")
        if s_sid != t_sid:
            peer = t_sid if s_sid == site_id else s_sid
            direction = "outbound" if s_sid == site_id else "inbound"
            cross_site_flows[(direction, peer)] += int(e["evidence"]["flow_count"])
        if len(sample_edges) < 60:
            sample_edges.append(
                {
                    "source": e["source"],
                    "target": e["target"],
                    "port": e["port"],
                    "layer": e["layer"],
                    "flow_count": e["evidence"]["flow_count"],
                }
            )

    site_findings = [
        f
        for f in estate.findings_index
        if f["source"] in site_node_ids or f["target"] in site_node_ids
    ]

    # Summarize buildings at this site for quick drill-down
    bldg_summary = build_site_buildings_detail(estate, site_id)["buildings"]

    return {
        "site": site,
        "selected_bu": business_unit,
        "total_nodes": len(site_nodes),
        "filtered_nodes_count": len(filtered_nodes),
        "buildings": bldg_summary,
        "business_units": [
            {"id": bu, "node_count": cnt}
            for bu, cnt in sorted(bu_counts.items())
        ],
        "sample_services": [
            {
                "id": n["id"],
                "kind": n["kind"],
                "substrate": n["substrate"],
                "business_unit": n["labels"]["business_unit"],
                "tier": n["labels"]["tier"],
                "building": n["labels"].get("building"),
                "rack": n["labels"].get("rack"),
                "u_slot": n["labels"].get("u_slot"),
            }
            for n in filtered_nodes[:80]
        ],
        "cross_site_flows": [
            {
                "direction": d,
                "peer_site": peer,
                "peer_name": SITE_BY_ID.get(peer, {}).get("name", peer),
                "flow_count": fc,
            }
            for (d, peer), fc in sorted(
                cross_site_flows.items(), key=lambda kv: -kv[1]
            )
        ],
        "findings": site_findings,
        "sample_edges": sample_edges,
    }


def build_site_buildings_detail(estate: EstateBundle, site_id: str) -> dict:
    """Return physical buildings, data halls, and per-rack rollups for a site."""
    if site_id not in SITE_BY_ID:
        raise KeyError(f"unknown site {site_id!r}")
    site = SITE_BY_ID[site_id]
    bldg_defs = site_buildings(site)

    site_nodes = [n for n in estate.graph["nodes"] if n["labels"].get("site") == site_id]
    node_map = {n["id"]: n for n in site_nodes}

    # Index findings per (building, rack)
    rack_findings: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for f in estate.findings_index:
        for endpoint in (f["source"], f["target"]):
            n = node_map.get(endpoint)
            if n and n["labels"].get("building") and n["labels"].get("rack"):
                rack_findings[(n["labels"]["building"], n["labels"]["rack"])].append(f)

    # Group nodes by (building, rack)
    rack_nodes: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for n in site_nodes:
        b = n["labels"].get("building")
        r = n["labels"].get("rack")
        if b and r:
            rack_nodes[(b, r)].append(n)

    buildings_out: list[dict] = []
    for b in bldg_defs:
        bid = b["id"]
        racks_out: list[dict] = []
        b_nodes = 0
        b_findings = 0
        b_high = 0
        b_bus: set[str] = set()
        for r in building_racks(b):
            rid = r["id"]
            r_nodes = rack_nodes.get((bid, rid), [])
            r_finds = rack_findings.get((bid, rid), [])
            r_high = sum(1 for f in r_finds if f["severity"] == "high")
            hosts = {n["labels"].get("host") for n in r_nodes if n["labels"].get("host")}
            bus = sorted({n["labels"]["business_unit"] for n in r_nodes})
            for bu in bus:
                b_bus.add(bu)
            b_nodes += len(r_nodes)
            b_findings += len(r_finds)
            b_high += r_high
            status = "high_risk" if r_high > 0 else ("drift" if r_finds else "healthy")
            racks_out.append(
                {
                    "id": rid,
                    "row": r["row"],
                    "position": r["position"],
                    "height_u": r["height_u"],
                    "node_count": len(r_nodes),
                    "host_count": len(hosts),
                    "used_u": min(40, len(hosts) * 2) + 2,  # +2U for ToR switches
                    "finding_count": len(r_finds),
                    "high_findings": r_high,
                    "status": status,
                    "business_units": bus,
                }
            )
        b_status = "high_risk" if b_high > 0 else ("drift" if b_findings else "healthy")
        buildings_out.append(
            {
                "id": bid,
                "name": b["name"],
                "hall": b["hall"],
                "rows": b["rows"],
                "racks_per_row": b["racks_per_row"],
                "node_count": b_nodes,
                "rack_count": len(racks_out),
                "finding_count": b_findings,
                "high_findings": b_high,
                "status": b_status,
                "business_units": sorted(b_bus),
                "racks": racks_out,
            }
        )

    return {
        "site": site,
        "buildings": buildings_out,
    }


def build_rack_detail(
    estate: EstateBundle,
    site_id: str,
    building_id: str,
    rack_id: str,
) -> dict:
    """Return full 42U rack elevation with mounted hosts, services, flows, and findings."""
    if site_id not in SITE_BY_ID:
        raise KeyError(f"unknown site {site_id!r}")
    site = SITE_BY_ID[site_id]
    bldg = next((b for b in site_buildings(site) if b["id"] == building_id), None)
    if bldg is None:
        raise KeyError(f"unknown building {building_id!r} at site {site_id!r}")
    rack_def = next((r for r in building_racks(bldg) if r["id"] == rack_id), None)
    if rack_def is None:
        raise KeyError(f"unknown rack {rack_id!r} in building {building_id!r}")

    all_nodes = {n["id"]: n for n in estate.graph["nodes"]}
    rack_nodes = [
        n
        for n in estate.graph["nodes"]
        if n["labels"].get("site") == site_id
        and n["labels"].get("building") == building_id
        and n["labels"].get("rack") == rack_id
    ]
    rack_node_ids = {n["id"] for n in rack_nodes}

    # Index findings touching nodes in this rack
    node_findings: dict[str, list[dict]] = defaultdict(list)
    rack_findings: list[dict] = []
    for f in estate.findings_index:
        touched = False
        if f["source"] in rack_node_ids:
            node_findings[f["source"]].append(f)
            touched = True
        if f["target"] in rack_node_ids:
            node_findings[f["target"]].append(f)
            touched = True
        if touched:
            rack_findings.append(f)

    # Index edges touching nodes in this rack
    node_out: dict[str, list[dict]] = defaultdict(list)
    node_in: dict[str, list[dict]] = defaultdict(list)
    for e in estate.graph["edges"]:
        s, t = e["source"], e["target"]
        if s in rack_node_ids:
            peer = all_nodes.get(t, {})
            pl = peer.get("labels", {})
            node_out[s].append(
                {
                    "peer": t,
                    "port": e["port"],
                    "layer": e["layer"],
                    "flow_count": e["evidence"]["flow_count"],
                    "peer_site": pl.get("site"),
                    "peer_building": pl.get("building"),
                    "peer_rack": pl.get("rack"),
                }
            )
        if t in rack_node_ids:
            peer = all_nodes.get(s, {})
            pl = peer.get("labels", {})
            node_in[t].append(
                {
                    "peer": s,
                    "port": e["port"],
                    "layer": e["layer"],
                    "flow_count": e["evidence"]["flow_count"],
                    "peer_site": pl.get("site"),
                    "peer_building": pl.get("building"),
                    "peer_rack": pl.get("rack"),
                }
            )

    # Group rack nodes into physical 2U hosts by u_slot
    hosts_by_slot: dict[int, list[dict]] = defaultdict(list)
    for n in rack_nodes:
        slot = int(n["labels"].get("u_slot") or 2)
        hosts_by_slot[slot].append(n)

    units: list[dict] = [
        {
            "u_slot": 42,
            "u_height": 1,
            "host": f"{building_id}-{rack_id.lower()}-tor-a",
            "role": "tor_switch",
            "label": "ToR Leaf Switch A (100GbE · Active)",
            "tier": "network",
            "status": "healthy",
            "service_count": 0,
            "finding_count": 0,
            "services": [],
            "findings": [],
        },
        {
            "u_slot": 41,
            "u_height": 1,
            "host": f"{building_id}-{rack_id.lower()}-tor-b",
            "role": "tor_switch",
            "label": "ToR Leaf Switch B (100GbE · HA)",
            "tier": "network",
            "status": "healthy",
            "service_count": 0,
            "finding_count": 0,
            "services": [],
            "findings": [],
        },
    ]

    for slot in sorted(hosts_by_slot.keys(), reverse=True):
        members = hosts_by_slot[slot]
        host_id = members[0]["labels"].get("host") or f"{rack_id.lower()}-u{slot:02d}"
        u_height = int(members[0]["labels"].get("u_height") or 2)
        tiers = sorted({m["labels"]["tier"] for m in members})
        bus = sorted({m["labels"]["business_unit"] for m in members})
        h_finds = [f for m in members for f in node_findings.get(m["id"], ())]
        h_high = sum(1 for f in h_finds if f["severity"] == "high")
        status = "high_risk" if h_high > 0 else ("drift" if h_finds else "healthy")

        svcs_out = []
        for m in members:
            svcs_out.append(
                {
                    "id": m["id"],
                    "kind": m["kind"],
                    "business_unit": m["labels"]["business_unit"],
                    "tier": m["labels"]["tier"],
                    "outbound": sorted(
                        node_out.get(m["id"], ()), key=lambda x: -x["flow_count"]
                    )[:12],
                    "inbound": sorted(
                        node_in.get(m["id"], ()), key=lambda x: -x["flow_count"]
                    )[:12],
                    "findings": node_findings.get(m["id"], []),
                }
            )

        units.append(
            {
                "u_slot": slot,
                "u_height": u_height,
                "host": host_id,
                "role": "server",
                "label": f"{host_id} ({', '.join(bus[:2])})",
                "tier": tiers[0] if tiers else "app",
                "tiers": tiers,
                "business_units": bus,
                "status": status,
                "service_count": len(members),
                "finding_count": len(h_finds),
                "high_findings": h_high,
                "services": svcs_out,
                "findings": h_finds,
            }
        )

    return {
        "site": site,
        "building": bldg,
        "rack": rack_def,
        "total_services": len(rack_nodes),
        "total_hosts": len(hosts_by_slot),
        "total_findings": len(rack_findings),
        "units": units,
        "findings": rack_findings,
    }


def export_for_manifest(
    estate: EstateBundle,
    *,
    site_id: str | None = None,
) -> tuple[dict, dict]:
    """Export (graph_dict, declared_dict) compatible with G1-Manifest v1.0.

    If ``site_id`` is provided, slices the estate cleanly to that location plus
    its directly connected cross-site peers so operators can inspect one city
    or region inside G1-Manifest.
    """
    if not site_id:
        return estate.graph, estate.declared
    if site_id not in SITE_BY_ID:
        raise KeyError(f"unknown site {site_id!r}")

    site_node_ids = {
        n["id"] for n in estate.graph["nodes"] if n["labels"]["site"] == site_id
    }
    kept_edges = [
        e
        for e in estate.graph["edges"]
        if e["source"] in site_node_ids or e["target"] in site_node_ids
    ]
    kept_node_ids = set(site_node_ids)
    for e in kept_edges:
        kept_node_ids.add(e["source"])
        kept_node_ids.add(e["target"])

    kept_nodes = [n for n in estate.graph["nodes"] if n["id"] in kept_node_ids]
    graph_slice = dict(
        estate.graph,
        graph_id=f"{estate.graph['graph_id']}-{site_id}",
        nodes=kept_nodes,
        edges=kept_edges,
    )
    kept_services = [
        {
            **svc,
            "allowed_egress_services": [
                t for t in svc["allowed_egress_services"] if t in kept_node_ids
            ],
        }
        for svc in estate.declared["services"]
        if svc["service_id"] in kept_node_ids
    ]
    declared_slice = {"services": kept_services, "endpoints": {}}
    return graph_slice, declared_slice


_UNIT_TO_SITE = {
    "core-banking": "iad-aws",
    "markets-fix": "lon-hq",
    "wealth-ops": "chi-hub",
    "acquired-vanguard": "nyc-hq",
}
_FALLBACK_SITES = ("iad-aws", "lon-hq", "chi-hub", "nyc-hq", "fra-colo", "sin-aws")


def bundle_from_discovered_estate(descriptor) -> EstateBundle:
    """Adapt a discovered Estate Factory estate into a 3D Globe EstateBundle."""
    from ..cli import build_graph
    from ..reconcile import reconcile

    t0 = time.perf_counter()
    now = int(time.time())
    graph, declared = build_graph(None, issued_at=now, estate=descriptor)
    report = reconcile(graph, declared)

    undeclared_targets = {
        f["target"] for f in report.get("observed_undeclared", [])
    }

    unit_map: dict[str, str] = {}
    site_cursor: dict[str, int] = defaultdict(int)
    nodes_out: list[dict] = []

    for n in graph.nodes:
        labels = dict(n.labels)
        unit = str(labels.get("unit") or labels.get("substrate") or n.substrate or "core")
        if n.kind == "package":
            site_id = "ext-rogue" if n.id in undeclared_targets else "iad-colo"
            bu = "software-supply-chain"
        elif n.kind == "external" or n.id.startswith("ip:"):
            site_id = "ext-rogue"
            bu = "external"
        else:
            if unit in _UNIT_TO_SITE and _UNIT_TO_SITE[unit] in SITE_BY_ID:
                site_id = _UNIT_TO_SITE[unit]
            else:
                if unit not in unit_map:
                    unit_map[unit] = _FALLBACK_SITES[len(unit_map) % len(_FALLBACK_SITES)]
                site_id = unit_map[unit]
            bu = unit

        site = SITE_BY_ID[site_id]
        bldgs = site_buildings(site)
        idx = site_cursor[site_id]
        site_cursor[site_id] += 1
        bldg = bldgs[idx % len(bldgs)] if bldgs else None
        bldg_id = bldg["id"] if bldg else ""
        racks = building_racks(bldg) if bldg else []
        rack_id = racks[(idx // max(1, len(bldgs))) % len(racks)]["id"] if racks else ""
        u_pos = 2 + ((idx * 2) % 38)

        labels.update(
            {
                "site": site_id,
                "site_name": site["name"],
                "city": site["city"],
                "country": site["country"],
                "region": site["region"],
                "lat": site["lat"],
                "lon": site["lon"],
                "site_type": site["site_type"],
                "business_unit": bu,
                "namespace": bu,
                "building": bldg_id,
                "rack": rack_id,
                "u_pos": u_pos,
            }
        )
        nodes_out.append(
            {
                "id": n.id,
                "kind": n.kind,
                "substrate": n.substrate,
                "labels": labels,
            }
        )

    edges_out = [e.to_dict() for e in graph.edges]

    findings_index: list[dict] = []
    for f in report.get("observed_undeclared", []):
        obs = (f.get("observations") or [{}])[0]
        findings_index.append(
            {
                "type": "observed_undeclared",
                "source": f["source"],
                "target": f["target"],
                "severity": "high",
                "flow_count": int(obs.get("flow_count", 1)),
                "note": f"Observed package/dependency in {descriptor.estate_id} not in declared.json",
            }
        )
    for f in report.get("declared_unobserved", []):
        findings_index.append(
            {
                "type": "declared_unobserved",
                "source": f["source"],
                "target": f["target"],
                "severity": "low",
                "flow_count": 0,
                "note": f"Declared in {descriptor.estate_id} but not observed in SBOM/telemetry",
            }
        )

    graph_dict = graph.to_dict()
    graph_dict["nodes"] = nodes_out
    graph_dict["edges"] = edges_out

    declared_services = [
        {
            "service_id": n["id"],
            "kind": n["kind"],
            "substrate": n["substrate"],
            "labels": n["labels"],
            "allowed_egress_services": sorted(declared.targets_of(n["id"])),
        }
        for n in nodes_out
    ]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return EstateBundle(
        preset=f"estate:{descriptor.estate_id}",
        seed=0,
        scenarios={},
        issued_at=now,
        graph=graph_dict,
        declared={"services": declared_services, "endpoints": dict(declared.ip_to_service)},
        findings_index=findings_index,
        generation_ms=elapsed_ms,
    )
