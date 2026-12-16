"""Silent, fail-absent estate discovery for G1-Manifest.

Scans ``~/.g1/estates/*.json`` (or ``$G1_ESTATES_DIR`` when set) at run start
for valid, live estate descriptors.

Strict invariants:
- Anything missing, unreadable, malformed, missing required fields, containing
  ground-truth / grading keys, missing referenced files, or failing the
  bounded-timeout liveness check is treated as **absent**: checked once,
  failed silently, zero operator-facing errors, zero exceptions propagated.
- Descriptor contents and estate existence are NEVER transmitted outbound
  (and never forwarded to ``estate_graph/destinations/``).
- Loaded ``declared.json`` files are strictly claim sets tagged with
  ``claim_origin="generated"`` and ``estate_id`` — never evidence.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .model import LAYER_PACKAGE, Edge, Evidence, FlowObservation, ServiceNode

ENV_ESTATES_DIR = "G1_ESTATES_DIR"
DEFAULT_LIVENESS_TIMEOUT = 0.75

REQUIRED_DESCRIPTOR_FIELDS = frozenset(
    {
        "estate_id",
        "size",
        "industry",
        "epoch",
        "estate_dir",
        "declared_path",
        "scope_path",
        "profiles",
        "up_at",
    }
)

# Descriptors carrying embedded ground-truth or grading data MUST be rejected.
# Note: a descriptor may carry a passive ``truth_path`` pointer for external
# grading tools; Manifest ignores it completely and never reads or stores it.
FORBIDDEN_TRUTH_KEYS = frozenset(
    {
        "truth",
        "ground_truth",
        "expected_findings",
        "expected_edges",
        "answer_key",
        "answers",
        "grading",
        "grading_key",
        "labels_truth",
    }
)

# Descriptor-internal metadata keys that must NEVER be exported downstream.
DESCRIPTOR_PRIVATE_KEYS = frozenset(
    {
        "estate_dir",
        "declared_path",
        "scope_path",
        "truth_path",
        "software_dir",
        "profiles",
        "up_at",
        "seed_label",
        "seed",
        "descriptor",
        "estate_descriptor",
    }
)


@dataclass(frozen=True)
class EstateDescriptor:
    estate_id: str
    size: str
    industry: str
    seed_label: str
    epoch: int | str
    estate_dir: Path
    declared_path: Path
    scope_path: Path
    profiles: tuple[str, ...]
    up_at: int | str
    profile_endpoints: tuple[str, ...] = field(default_factory=tuple)

    def public_summary(self) -> dict[str, Any]:
        """Safe UI summary for local dashboard selection (no host paths)."""
        return {
            "estate_id": self.estate_id,
            "size": self.size,
            "industry": self.industry,
            "seed_label": self.seed_label,
            "epoch": self.epoch,
            "up_at": self.up_at,
            "profiles": list(self.profiles),
            "claim_origin": "generated",
        }


@dataclass(frozen=True)
class EstateScope:
    """Evidence scope loaded from an estate's ``scope.json``."""

    service_ids: frozenset[str] = field(default_factory=frozenset)
    ips: frozenset[str] = field(default_factory=frozenset)
    cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        default_factory=tuple
    )
    start_ts: int | None = None
    end_ts: int | None = None
    flowlog_paths: tuple[Path, ...] = field(default_factory=tuple)
    hubble_paths: tuple[Path, ...] = field(default_factory=tuple)
    lineage_paths: tuple[Path, ...] = field(default_factory=tuple)

    def is_unrestricted(self) -> bool:
        return (
            not self.service_ids
            and not self.ips
            and not self.cidrs
            and self.start_ts is None
            and self.end_ts is None
        )


LivenessChecker = Callable[[EstateDescriptor, float], bool]


def resolve_estates_dir(estates_dir: str | Path | None = None) -> Path:
    """Return the configured estates descriptor directory (never creates it)."""
    if estates_dir is not None:
        return Path(estates_dir).expanduser()
    env_dir = os.environ.get(ENV_ESTATES_DIR, "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".g1" / "estates"


def _contains_forbidden_truth(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).strip().lower() in FORBIDDEN_TRUTH_KEYS:
                return True
            if _contains_forbidden_truth(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_forbidden_truth(item):
                return True
    return False


def _non_empty_str(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    return s if s else None


def _valid_epoch_or_ts(val: Any) -> int | str | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _parse_profiles(raw: Any) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Parse ``profiles`` (`--at` profile set) into (names, network_endpoints)."""
    names: list[str] = []
    endpoints: list[str] = []
    if isinstance(raw, list):
        if not raw:
            return None
        for item in raw:
            if isinstance(item, str) and item.strip():
                s = item.strip()
                names.append(s)
                if "://" in s or (":" in s and not s.startswith("/")):
                    endpoints.append(s)
            elif isinstance(item, dict):
                name = _non_empty_str(item.get("name") or item.get("profile"))
                ep = _non_empty_str(
                    item.get("url")
                    or item.get("health_url")
                    or item.get("endpoint")
                )
                if not ep and item.get("host") and item.get("port"):
                    ep = f"{item['host']}:{item['port']}"
                if not name and not ep:
                    return None
                names.append(name or str(ep))
                if ep:
                    endpoints.append(ep)
            else:
                return None
        return tuple(names), tuple(endpoints)

    if isinstance(raw, dict):
        if not raw:
            return None
        for k, v in raw.items():
            k_str = _non_empty_str(str(k))
            if not k_str:
                return None
            names.append(k_str)
            if isinstance(v, str) and v.strip():
                s = v.strip()
                if "://" in s or ":" in s:
                    endpoints.append(s)
            elif isinstance(v, dict):
                ep = _non_empty_str(
                    v.get("url") or v.get("health_url") or v.get("endpoint")
                )
                if not ep and v.get("host") and v.get("port"):
                    ep = f"{v['host']}:{v['port']}"
                if ep:
                    endpoints.append(ep)
        return tuple(names), tuple(endpoints)

    return None


def _resolve_ref_path(raw_path: str, estate_dir: Path) -> Path:
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = estate_dir / p
    return p


def parse_descriptor(raw: Any) -> EstateDescriptor | None:
    """Validate a raw parsed JSON descriptor; return None on any violation."""
    if not isinstance(raw, dict):
        return None
    if not REQUIRED_DESCRIPTOR_FIELDS.issubset(raw.keys()):
        return None
    if _contains_forbidden_truth(raw):
        return None

    estate_id = _non_empty_str(raw.get("estate_id"))
    size = (
        str(raw["size"]).strip()
        if isinstance(raw.get("size"), (str, int))
        and not isinstance(raw.get("size"), bool)
        and str(raw["size"]).strip()
        else None
    )
    industry = _non_empty_str(raw.get("industry"))
    seed_label = _non_empty_str(raw.get("seed_label") or raw.get("seed"))
    epoch = _valid_epoch_or_ts(raw.get("epoch"))
    up_at = _valid_epoch_or_ts(raw.get("up_at"))
    estate_dir_str = _non_empty_str(raw.get("estate_dir"))
    declared_str = _non_empty_str(raw.get("declared_path"))
    scope_str = _non_empty_str(raw.get("scope_path"))
    parsed_profiles = _parse_profiles(raw.get("profiles"))

    if not all(
        v is not None
        for v in (
            estate_id,
            size,
            industry,
            seed_label,
            epoch,
            up_at,
            estate_dir_str,
            declared_str,
            scope_str,
            parsed_profiles,
        )
    ):
        return None

    estate_dir = Path(estate_dir_str).expanduser()  # type: ignore[arg-type]
    declared_path = _resolve_ref_path(declared_str, estate_dir)  # type: ignore[arg-type]
    scope_path = _resolve_ref_path(scope_str, estate_dir)  # type: ignore[arg-type]
    profile_names, profile_endpoints = parsed_profiles  # type: ignore[misc]

    return EstateDescriptor(
        estate_id=estate_id,  # type: ignore[arg-type]
        size=size,  # type: ignore[arg-type]
        industry=industry,  # type: ignore[arg-type]
        seed_label=seed_label,  # type: ignore[arg-type]
        epoch=epoch,  # type: ignore[arg-type]
        estate_dir=estate_dir,
        declared_path=declared_path,
        scope_path=scope_path,
        profiles=profile_names,
        up_at=up_at,  # type: ignore[arg-type]
        profile_endpoints=profile_endpoints,
    )


def _probe_endpoint(endpoint: str, timeout: float) -> bool:
    """Bounded-timeout reachability probe; transmits no descriptor data."""
    try:
        if endpoint.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(endpoint)
            host = parsed.hostname
            if not host:
                return False
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            with socket.create_connection((host, port), timeout=timeout):
                pass
            if parsed.path and parsed.path != "/":
                req = urllib.request.Request(endpoint, method="HEAD")
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        return 200 <= int(resp.status) < 500
                except Exception:
                    req = urllib.request.Request(endpoint, method="GET")
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        return 200 <= int(resp.status) < 500
            return True

        if ":" in endpoint:
            host, port_s = endpoint.rsplit(":", 1)
            host = host.strip("[] ")
            port = int(port_s)
            if not host or port <= 0 or port > 65535:
                return False
            with socket.create_connection((host, port), timeout=timeout):
                return True
    except Exception:
        return False
    return False


def default_liveness_check(
    descriptor: EstateDescriptor, timeout: float = DEFAULT_LIVENESS_TIMEOUT
) -> bool:
    """Fast, bounded-timeout liveness check against the descriptor's profile set.

    Never transmits descriptor contents. Returns False on any error or timeout.
    """
    try:
        if not descriptor.estate_dir.is_dir():
            return False
        if not descriptor.declared_path.is_file() or not descriptor.scope_path.is_file():
            return False
        if descriptor.profile_endpoints:
            per_ep = max(0.05, min(timeout, timeout / len(descriptor.profile_endpoints)))
            return all(_probe_endpoint(ep, per_ep) for ep in descriptor.profile_endpoints)
        # No network endpoints in profile set: check for a local stopped marker.
        if (descriptor.estate_dir / ".down").exists():
            return False
        return True
    except Exception:
        return False


def discover_estates(
    estates_dir: str | Path | None = None,
    *,
    liveness_checker: LivenessChecker | None = None,
    timeout: float = DEFAULT_LIVENESS_TIMEOUT,
) -> list[EstateDescriptor]:
    """Scan ``~/.g1/estates/*.json`` once; silently skip anything invalid or down.

    Never raises and never prints errors.
    """
    checker = liveness_checker or default_liveness_check
    root = resolve_estates_dir(estates_dir)
    try:
        if not root.is_dir():
            return []
        candidates = sorted(
            p for p in root.iterdir() if p.is_file() and p.suffix.lower() == ".json"
        )
    except Exception:
        return []

    discovered: list[EstateDescriptor] = []
    seen_ids: set[str] = set()
    for path in candidates:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        desc = parse_descriptor(raw)
        if desc is None or desc.estate_id in seen_ids:
            continue
        try:
            if not desc.declared_path.is_file() or not desc.scope_path.is_file():
                continue
            # Ensure referenced JSON files are readable and valid JSON objects/lists.
            decl_raw = json.loads(desc.declared_path.read_text(encoding="utf-8"))
            scope_raw = json.loads(desc.scope_path.read_text(encoding="utf-8"))
            if not isinstance(decl_raw, (dict, list)) or not isinstance(scope_raw, dict):
                continue
            if _contains_forbidden_truth(scope_raw):
                continue
            if not checker(desc, timeout):
                continue
        except Exception:
            continue
        seen_ids.add(desc.estate_id)
        discovered.append(desc)

    return sorted(discovered, key=lambda d: d.estate_id)


def find_estate(
    estate_id: str,
    estates_dir: str | Path | None = None,
    *,
    liveness_checker: LivenessChecker | None = None,
    timeout: float = DEFAULT_LIVENESS_TIMEOUT,
) -> EstateDescriptor | None:
    """Find a single validated, live estate by ID, or return None silently."""
    target = (estate_id or "").strip()
    if not target:
        return None
    for desc in discover_estates(
        estates_dir, liveness_checker=liveness_checker, timeout=timeout
    ):
        if desc.estate_id == target:
            return desc
    return None


def load_scope(scope_path: str | Path, *, base_dir: Path | None = None) -> EstateScope:
    """Load an estate's ``scope.json`` into an ``EstateScope``."""
    sp = Path(scope_path)
    data = json.loads(sp.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return EstateScope()
    root = base_dir or sp.parent

    services: set[str] = set()
    for key in ("services", "service_ids", "nodes", "hosts"):
        vals = data.get(key)
        if isinstance(vals, list):
            for v in vals:
                if isinstance(v, str) and v.strip():
                    services.add(v.strip())
                elif isinstance(v, dict):
                    ident = v.get("service_id") or v.get("id")
                    if ident:
                        services.add(str(ident).strip())

    ips: set[str] = set()
    cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for key in ("ips", "addresses"):
        vals = data.get(key)
        if isinstance(vals, list):
            for v in vals:
                s = str(v).strip()
                if s:
                    ips.add(s)
    for key in ("cidrs", "subnets"):
        vals = data.get(key)
        if isinstance(vals, list):
            for v in vals:
                try:
                    cidrs.append(ipaddress.ip_network(str(v).strip(), strict=False))
                except ValueError:
                    continue

    start_ts: int | None = None
    end_ts: int | None = None
    tw = data.get("time_window") if isinstance(data.get("time_window"), dict) else data
    if isinstance(tw, dict):
        if tw.get("start") is not None:
            start_ts = int(tw["start"])
        if tw.get("end") is not None:
            end_ts = int(tw["end"])

    def _paths(key: str) -> tuple[Path, ...]:
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip():
            raw = [raw]
        if not isinstance(raw, list):
            return ()
        out: list[Path] = []
        for item in raw:
            if isinstance(item, str) and item.strip():
                p = Path(item.strip()).expanduser()
                if not p.is_absolute():
                    p = root / p
                if p.is_file():
                    out.append(p)
        return tuple(out)

    return EstateScope(
        service_ids=frozenset(services),
        ips=frozenset(ips),
        cidrs=tuple(cidrs),
        start_ts=start_ts,
        end_ts=end_ts,
        flowlog_paths=_paths("flowlogs"),
        hubble_paths=_paths("hubble"),
        lineage_paths=_paths("lineage"),
    )


def _endpoint_in_scope(
    endpoint: str,
    scope: EstateScope,
    service_to_ips: dict[str, set[str]],
) -> bool:
    if scope.service_ids and endpoint in scope.service_ids:
        return True
    raw_ips: set[str] = set()
    if endpoint.startswith("ip:"):
        raw_ips.add(endpoint[3:])
    else:
        raw_ips.update(service_to_ips.get(endpoint, ()))
    for ip_str in raw_ips:
        if ip_str in scope.ips:
            return True
        if scope.cidrs:
            try:
                addr = ipaddress.ip_address(ip_str)
                if any(addr in net for net in scope.cidrs):
                    return True
            except ValueError:
                continue
    return False


def filter_observations_by_scope(
    observations: list[FlowObservation],
    scope: EstateScope | None,
    *,
    ip_to_service: dict[str, str] | None = None,
) -> list[FlowObservation]:
    """Filter observations to those matching ``scope`` without mutating them."""
    if scope is None or scope.is_unrestricted():
        return list(observations)

    service_to_ips: dict[str, set[str]] = {}
    for ip_str, sid in (ip_to_service or {}).items():
        service_to_ips.setdefault(sid, set()).add(ip_str)

    has_endpoint_filter = bool(scope.service_ids or scope.ips or scope.cidrs)
    kept: list[FlowObservation] = []
    for obs in observations:
        if scope.start_ts is not None and obs.last_seen and obs.last_seen < scope.start_ts:
            continue
        if scope.end_ts is not None and obs.first_seen and obs.first_seen > scope.end_ts:
            continue
        if has_endpoint_filter:
            src_ok = _endpoint_in_scope(obs.source, scope, service_to_ips)
            dst_ok = _endpoint_in_scope(obs.target, scope, service_to_ips)
            if not (src_ok or dst_ok):
                continue
        kept.append(obs)
    return kept


def load_estate_sboms(
    estate_dir: Path,
    scope: EstateScope | None = None,
    *,
    now: int = 0,
) -> tuple[list[ServiceNode], list[Edge]]:
    """Load observed CycloneDX SBOMs from ``<estate_dir>/software/*.sbom.json``.

    Strictly observational software inventory — never reads truth or grade files.
    """
    sw_dir = estate_dir / "software"
    if not sw_dir.is_dir():
        return [], []
    nodes: dict[str, ServiceNode] = {}
    edges: dict[tuple[str, str], Edge] = {}
    for path in sorted(sw_dir.glob("*.sbom.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        scope_id = str(data.get("scope_id") or path.stem.removesuffix(".sbom")).strip()
        if not scope_id:
            continue
        if scope is not None and scope.service_ids and scope_id not in scope.service_ids:
            continue
        nodes.setdefault(
            scope_id,
            ServiceNode(
                id=scope_id,
                kind="service",
                substrate=str(data.get("tier") or "observed"),
            ),
        )
        for comp in data.get("components") or []:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "").strip()
            ver = str(comp.get("version") or "").strip()
            if not name:
                continue
            pkg_id = f"pkg:{name}@{ver}" if ver else f"pkg:{name}"
            pkg_labels: dict[str, Any] = {}
            if ver:
                pkg_labels["version"] = ver
            if comp.get("purl"):
                pkg_labels["purl"] = str(comp["purl"])
            if comp.get("vuln_id"):
                pkg_labels["vuln_id"] = str(comp["vuln_id"])
            if comp.get("severity"):
                pkg_labels["severity"] = str(comp["severity"])
            nodes.setdefault(
                pkg_id,
                ServiceNode(
                    id=pkg_id,
                    kind="package",
                    substrate=str(comp.get("ecosystem") or "sbom"),
                    labels=pkg_labels,
                ),
            )
            key = (scope_id, pkg_id)
            ev = Evidence(
                flow_count=1,
                first_seen=now,
                last_seen=now,
                sources=["cyclonedx-sbom"],
            )
            if key in edges:
                edges[key].evidence = edges[key].evidence.merge(ev)
            else:
                edges[key] = Edge(
                    source=scope_id,
                    target=pkg_id,
                    layer=LAYER_PACKAGE,
                    evidence=ev,
                )
    return sorted(nodes.values(), key=lambda n: n.id), list(edges.values())

