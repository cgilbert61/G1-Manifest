"""Importer for a declared estate model, in Warrant's shape.

The declared model is what a human (or an estate loader transcribing one)
says the dependencies are: a list of services, each with ``service_id`` and
``allowed_egress_services``. This is the *claim*. Everything else in this
package exists to check the claim against evidence.

Accepted input: either a bare list of service objects, or an object with
``services`` plus an optional top-level ``endpoints`` map (ip -> service_id).
A service may also carry ``addresses``/``ips`` (merged into the ip map) and
``substrate``/``kind``/``labels`` metadata for its node.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..model import ServiceNode


@dataclass
class DeclaredModel:
    nodes: list[ServiceNode] = field(default_factory=list)
    # Declared egress as (source, target) pairs — Warrant's lists carry no
    # ports, so reconciliation compares at pair level (see reconcile.py).
    pairs: set[tuple[str, str]] = field(default_factory=set)
    ip_to_service: dict[str, str] = field(default_factory=dict)
    # Optional provenance when claims come from a discovered generated estate.
    claim_origin: str = ""
    estate_id: str = ""

    def targets_of(self, service_id: str) -> set[str]:
        return {t for (s, t) in self.pairs if s == service_id}


def parse_declared(
    data,
    *,
    claim_origin: str = "",
    estate_id: str = "",
) -> DeclaredModel:
    if isinstance(data, list):
        services, assets, endpoints = data, [], {}
    else:
        services = data.get("services", [])
        assets = data.get("assets", []) if not services else []
        endpoints = data.get("endpoints", {}) or {}
    model = DeclaredModel(claim_origin=claim_origin, estate_id=estate_id)
    model.ip_to_service.update(endpoints)
    for svc in services:
        sid = svc["service_id"]
        labels = dict(svc.get("labels", {}))
        if claim_origin:
            labels["claim_origin"] = claim_origin
        if estate_id:
            labels["estate_id"] = estate_id
        model.nodes.append(
            ServiceNode(
                id=sid,
                kind=svc.get("kind", "service"),
                substrate=svc.get("substrate", "declared"),
                labels=labels,
            )
        )
        for ip in svc.get("addresses", []) + svc.get("ips", []):
            model.ip_to_service[ip] = sid
        for peer in svc.get("allowed_egress_services", []):
            target = peer["service_id"] if isinstance(peer, dict) else peer
            if target != sid:
                model.pairs.add((sid, target))
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        aid = str(asset.get("id") or asset.get("service_id") or "").strip()
        if not aid:
            continue
        labels = dict(asset.get("labels", {}))
        for k in ("role", "unit", "env", "tier", "claimed_class", "claimed_tls_version"):
            if asset.get(k):
                labels[k] = str(asset[k])
        if claim_origin:
            labels["claim_origin"] = claim_origin
        if estate_id:
            labels["estate_id"] = estate_id
        model.nodes.append(
            ServiceNode(
                id=aid,
                kind=str(asset.get("kind") or "service"),
                substrate=str(asset.get("substrate") or asset.get("env") or "declared"),
                labels=labels,
            )
        )
        for ip in (asset.get("addresses") or []) + (asset.get("ips") or []):
            model.ip_to_service[str(ip)] = aid
        for peer in asset.get("allowed_egress_services") or []:
            target = peer["service_id"] if isinstance(peer, dict) else str(peer)
            if target and target != aid:
                model.pairs.add((aid, target))
        for pkg in asset.get("claimed_packages") or []:
            pkg_s = str(pkg).strip()
            if pkg_s:
                model.pairs.add((aid, f"pkg:{pkg_s}"))
    return model


def load_declared(
    path: str,
    *,
    claim_origin: str = "",
    estate_id: str = "",
) -> DeclaredModel:
    with open(path, encoding="utf-8") as fh:
        return parse_declared(
            json.load(fh), claim_origin=claim_origin, estate_id=estate_id
        )
