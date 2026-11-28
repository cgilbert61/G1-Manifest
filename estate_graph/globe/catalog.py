"""Real-world Fortune 500 global site, cloud region, and business-unit catalog.

All coordinates are real public city / cloud-region / Tier-1 colocation hub
lat/lon positions across NA, EMEA, APAC, and LATAM.
"""

from __future__ import annotations

GLOBAL_SITES: list[dict] = [
    # --- North America (NA) ---
    {
        "id": "nyc-hq",
        "name": "New York Global HQ",
        "city": "New York",
        "country": "US",
        "region": "NA",
        "lat": 40.7128,
        "lon": -74.0060,
        "site_type": "hq",
        "substrate": "onprem-dc",
        "weight": 1.4,
        "business_units": ["payments-core", "identity-iam", "trading-risk", "corp-workstations"],
    },
    {
        "id": "chi-hub",
        "name": "Chicago Trading & Ops Hub",
        "city": "Chicago",
        "country": "US",
        "region": "NA",
        "lat": 41.8781,
        "lon": -87.6298,
        "site_type": "campus",
        "substrate": "onprem-dc",
        "weight": 1.1,
        "business_units": ["trading-risk", "erp-sap", "corp-workstations"],
    },
    {
        "id": "iad-aws",
        "name": "AWS us-east-1 (Ashburn)",
        "city": "Ashburn",
        "country": "US",
        "region": "NA",
        "lat": 39.0438,
        "lon": -77.4874,
        "site_type": "cloud",
        "substrate": "aws",
        "weight": 2.2,
        "business_units": ["payments-core", "customer-edge", "data-lake-ai", "identity-iam"],
    },
    {
        "id": "iad-colo",
        "name": "Equinix DC11 (Ashburn)",
        "city": "Ashburn",
        "country": "US",
        "region": "NA",
        "lat": 39.0160,
        "lon": -77.4590,
        "site_type": "colo",
        "substrate": "kubernetes",
        "weight": 1.3,
        "business_units": ["payments-core", "erp-sap", "trading-risk"],
    },
    {
        "id": "dfw-colo",
        "name": "Equinix DA11 (Dallas)",
        "city": "Dallas",
        "country": "US",
        "region": "NA",
        "lat": 32.7767,
        "lon": -96.7970,
        "site_type": "colo",
        "substrate": "onprem-dc",
        "weight": 1.0,
        "business_units": ["erp-sap", "data-lake-ai"],
    },
    {
        "id": "dsm-gcp",
        "name": "GCP us-central1 (Iowa)",
        "city": "Council Bluffs",
        "country": "US",
        "region": "NA",
        "lat": 41.2619,
        "lon": -95.8608,
        "site_type": "cloud",
        "substrate": "gcp",
        "weight": 1.5,
        "business_units": ["data-lake-ai", "customer-edge"],
    },
    {
        "id": "sjc-azure",
        "name": "Azure westus2 (Silicon Valley)",
        "city": "San Jose",
        "country": "US",
        "region": "NA",
        "lat": 37.3382,
        "lon": -121.8863,
        "site_type": "cloud",
        "substrate": "azure",
        "weight": 1.3,
        "business_units": ["identity-iam", "customer-edge", "corp-workstations"],
    },
    # --- EMEA ---
    {
        "id": "lon-hq",
        "name": "London EMEA HQ",
        "city": "London",
        "country": "GB",
        "region": "EMEA",
        "lat": 51.5074,
        "lon": -0.1278,
        "site_type": "hq",
        "substrate": "onprem-dc",
        "weight": 1.3,
        "business_units": ["payments-core", "trading-risk", "identity-iam", "corp-workstations"],
    },
    {
        "id": "dub-aws",
        "name": "AWS eu-west-1 (Dublin)",
        "city": "Dublin",
        "country": "IE",
        "region": "EMEA",
        "lat": 53.3498,
        "lon": -6.2603,
        "site_type": "cloud",
        "substrate": "aws",
        "weight": 1.8,
        "business_units": ["payments-core", "customer-edge", "data-lake-ai"],
    },
    {
        "id": "fra-colo",
        "name": "Equinix FR5 (Frankfurt)",
        "city": "Frankfurt",
        "country": "DE",
        "region": "EMEA",
        "lat": 50.1109,
        "lon": 8.6821,
        "site_type": "colo",
        "substrate": "kubernetes",
        "weight": 1.4,
        "business_units": ["payments-core", "erp-sap", "identity-iam"],
    },
    {
        "id": "ams-azure",
        "name": "Azure westeurope (Amsterdam)",
        "city": "Amsterdam",
        "country": "NL",
        "region": "EMEA",
        "lat": 52.3676,
        "lon": 4.9041,
        "site_type": "cloud",
        "substrate": "azure",
        "weight": 1.2,
        "business_units": ["identity-iam", "erp-sap", "corp-workstations"],
    },
    {
        "id": "zrh-colo",
        "name": "Zurich Core Banking Vault",
        "city": "Zurich",
        "country": "CH",
        "region": "EMEA",
        "lat": 47.3769,
        "lon": 8.5417,
        "site_type": "colo",
        "substrate": "onprem-dc",
        "weight": 0.9,
        "business_units": ["payments-core", "trading-risk"],
    },
    # --- APAC ---
    {
        "id": "sin-aws",
        "name": "AWS ap-southeast-1 (Singapore)",
        "city": "Singapore",
        "country": "SG",
        "region": "APAC",
        "lat": 1.3521,
        "lon": 103.8198,
        "site_type": "cloud",
        "substrate": "aws",
        "weight": 1.6,
        "business_units": ["payments-core", "customer-edge", "data-lake-ai", "corp-workstations"],
    },
    {
        "id": "tyo-gcp",
        "name": "GCP asia-northeast1 (Tokyo)",
        "city": "Tokyo",
        "country": "JP",
        "region": "APAC",
        "lat": 35.6762,
        "lon": 139.6503,
        "site_type": "cloud",
        "substrate": "gcp",
        "weight": 1.3,
        "business_units": ["trading-risk", "customer-edge", "data-lake-ai"],
    },
    {
        "id": "hkg-colo",
        "name": "Equinix HK1 (Hong Kong)",
        "city": "Hong Kong",
        "country": "HK",
        "region": "APAC",
        "lat": 22.3193,
        "lon": 114.1694,
        "site_type": "colo",
        "substrate": "kubernetes",
        "weight": 1.0,
        "business_units": ["trading-risk", "payments-core"],
    },
    {
        "id": "syd-aws",
        "name": "AWS ap-southeast-2 (Sydney)",
        "city": "Sydney",
        "country": "AU",
        "region": "APAC",
        "lat": -33.8688,
        "lon": 151.2093,
        "site_type": "cloud",
        "substrate": "aws",
        "weight": 0.9,
        "business_units": ["customer-edge", "corp-workstations"],
    },
    # --- LATAM ---
    {
        "id": "gru-hub",
        "name": "São Paulo LATAM Hub",
        "city": "São Paulo",
        "country": "BR",
        "region": "LATAM",
        "lat": -23.5505,
        "lon": -46.6333,
        "site_type": "campus",
        "substrate": "aws",
        "weight": 0.9,
        "business_units": ["customer-edge", "payments-core", "corp-workstations"],
    },
    # --- External SaaS / Partners / Planted Risk Endpoints ---
    {
        "id": "ext-saas-us",
        "name": "External SaaS & Payment Rails (US)",
        "city": "San Francisco",
        "country": "US",
        "region": "EXTERNAL",
        "lat": 37.7749,
        "lon": -122.4194,
        "site_type": "external",
        "substrate": "external",
        "weight": 0.0,
        "business_units": ["external-saas"],
    },
    {
        "id": "ext-swift-eu",
        "name": "SWIFT & EU Clearing Rails",
        "city": "Brussels",
        "country": "BE",
        "region": "EXTERNAL",
        "lat": 50.8503,
        "lon": 4.3517,
        "site_type": "external",
        "substrate": "external",
        "weight": 0.0,
        "business_units": ["external-saas"],
    },
    {
        "id": "ext-rogue",
        "name": "Unapproved External Endpoint (198.51.100.77)",
        "city": "Unknown / External",
        "country": "EXT",
        "region": "EXTERNAL",
        "lat": 59.3293,
        "lon": 18.0686,
        "site_type": "rogue",
        "substrate": "external",
        "weight": 0.0,
        "business_units": ["external-rogue"],
    },
]

SITE_BY_ID: dict[str, dict] = {s["id"]: s for s in GLOBAL_SITES}


def site_buildings(site: dict) -> list[dict]:
    """Return deterministic physical buildings / data halls / AZ clusters for a site."""
    sid = site["id"]
    stype = site["site_type"]
    if stype in ("external", "rogue"):
        return []
    if stype == "cloud":
        sub = site["substrate"].upper()
        return [
            {
                "id": f"{sid}-az1",
                "name": f"{sub} Zone-A (Primary Compute)",
                "hall": "AZ-A · Hall 1",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 4,
            },
            {
                "id": f"{sid}-az2",
                "name": f"{sub} Zone-B (HA & Data Tier)",
                "hall": "AZ-B · Hall 2",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 4,
            },
            {
                "id": f"{sid}-az3",
                "name": f"{sub} Zone-C (Edge & AI Pod)",
                "hall": "AZ-C · Hall 3",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 3,
            },
        ]
    if stype == "hq":
        return [
            {
                "id": f"{sid}-bldg-a",
                "name": "Tower A — Core Data Center",
                "hall": "Floor B2 · Cage 1",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 4,
            },
            {
                "id": f"{sid}-bldg-b",
                "name": "Tower B — Trading & IAM Vault",
                "hall": "Floor 4 · Secure Room",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 3,
            },
        ]
    if stype == "colo":
        return [
            {
                "id": f"{sid}-hall-1",
                "name": "Data Hall 1 — Cage A (Production)",
                "hall": "Hall 1 · Cold Aisle A",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 4,
            },
            {
                "id": f"{sid}-hall-2",
                "name": "Data Hall 2 — Cage B (DR & Storage)",
                "hall": "Hall 2 · Cold Aisle B",
                "rows": ["Row-A", "Row-B"],
                "racks_per_row": 4,
            },
        ]
    # campus
    return [
        {
            "id": f"{sid}-bldg-1",
            "name": "Building 1 — Operations Hub",
            "hall": "Floor 1 · MDF Room",
            "rows": ["Row-A", "Row-B"],
            "racks_per_row": 3,
        },
        {
            "id": f"{sid}-bldg-2",
            "name": "Building 2 — Regional Compute Annex",
            "hall": "Floor 2 · IDF-2",
            "rows": ["Row-A", "Row-B"],
            "racks_per_row": 3,
        },
    ]


def building_racks(building: dict) -> list[dict]:
    """Enumerate all 42U racks in a building."""
    racks: list[dict] = []
    idx = 1
    for row in building["rows"]:
        for pos in range(1, building["racks_per_row"] + 1):
            racks.append(
                {
                    "id": f"R{idx:02d}",
                    "row": row,
                    "position": pos,
                    "height_u": 42,
                }
            )
            idx += 1
    return racks

BUSINESS_UNIT_TEMPLATES: dict[str, list[tuple[str, str, int]]] = {
    # (service_prefix, tier, default_port)
    "payments-core": [
        ("checkout-gateway", "edge", 443),
        ("payments-orchestrator", "app", 8443),
        ("ledger-writer", "app", 8443),
        ("fraud-scorer", "ml", 8080),
        ("settlement-engine", "batch", 9000),
        ("payments-postgres", "data", 5432),
        ("payments-kafka", "mq", 9092),
    ],
    "identity-iam": [
        ("sso-broker", "edge", 443),
        ("oidc-issuer", "app", 8443),
        ("mfa-verifier", "app", 8443),
        ("directory-sync", "app", 636),
        ("vault-kms", "security", 8200),
        ("iam-audit-db", "data", 5432),
    ],
    "data-lake-ai": [
        ("ingest-router", "app", 8080),
        ("spark-etl-worker", "compute", 7077),
        ("feature-store", "ml", 8080),
        ("llm-inference-gw", "ml", 8443),
        ("lakehouse-catalog", "data", 9083),
        ("snowflake-bridge", "data", 443),
    ],
    "erp-sap": [
        ("erp-portal", "edge", 443),
        ("sap-order-svc", "app", 8000),
        ("supply-chain-api", "app", 8443),
        ("payroll-batch", "batch", 9000),
        ("erp-hana-db", "data", 30015),
    ],
    "trading-risk": [
        ("fix-gateway", "edge", 9876),
        ("order-router", "app", 8443),
        ("risk-calculator", "compute", 8080),
        ("market-data-feed", "mq", 9092),
        ("positions-db", "data", 5432),
    ],
    "customer-edge": [
        ("cdn-ingress", "edge", 443),
        ("web-bff", "edge", 8443),
        ("mobile-api", "edge", 8443),
        ("session-redis", "cache", 6379),
        ("search-index", "data", 9200),
    ],
    "corp-workstations": [
        ("corp-laptop", "endpoint", 443),
        ("vdi-desktop", "endpoint", 443),
        ("mdm-agent", "security", 8443),
    ],
}

# Backbone WAN / Cloud peering links between global sites
WAN_BACKBONE: list[tuple[str, str, str]] = [
    # (src_site, dst_site, business_unit)
    ("nyc-hq", "iad-aws", "payments-core"),
    ("nyc-hq", "iad-colo", "trading-risk"),
    ("nyc-hq", "chi-hub", "trading-risk"),
    ("nyc-hq", "lon-hq", "payments-core"),
    ("chi-hub", "dfw-colo", "erp-sap"),
    ("chi-hub", "dsm-gcp", "data-lake-ai"),
    ("iad-aws", "dsm-gcp", "data-lake-ai"),
    ("iad-aws", "sjc-azure", "identity-iam"),
    ("iad-aws", "dub-aws", "payments-core"),
    ("iad-aws", "gru-hub", "customer-edge"),
    ("iad-colo", "fra-colo", "payments-core"),
    ("sjc-azure", "tyo-gcp", "customer-edge"),
    ("lon-hq", "dub-aws", "payments-core"),
    ("lon-hq", "fra-colo", "erp-sap"),
    ("lon-hq", "zrh-colo", "trading-risk"),
    ("dub-aws", "ams-azure", "identity-iam"),
    ("dub-aws", "sin-aws", "data-lake-ai"),
    ("fra-colo", "zrh-colo", "payments-core"),
    ("fra-colo", "sin-aws", "payments-core"),
    ("sin-aws", "tyo-gcp", "data-lake-ai"),
    ("sin-aws", "hkg-colo", "trading-risk"),
    ("sin-aws", "syd-aws", "customer-edge"),
    ("tyo-gcp", "hkg-colo", "trading-risk"),
    ("gru-hub", "iad-aws", "payments-core"),
]

PRESETS: dict[str, dict] = {
    "midmarket": {"label": "Mid-Market (1,000 nodes)", "target_nodes": 1000},
    "enterprise": {"label": "Enterprise (5,000 nodes)", "target_nodes": 5000},
    "f500": {"label": "Fortune 500 (15,000 nodes)", "target_nodes": 15000},
    "mega": {"label": "Global Mega-Corp (25,000 nodes)", "target_nodes": 25000},
}
