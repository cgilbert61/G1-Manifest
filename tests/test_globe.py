"""Tests for G1-Manifest integrated 3D Global View, Building/Rack drill-down, and F500 Demo."""

from __future__ import annotations

import json
import threading
import urllib.request

from estate_graph.serve import serve_views


def test_globe_ui_building_rack_and_publish_to_webgl(tmp_path):
    server = serve_views(
        tmp_path / "views",
        host="127.0.0.1",
        port=0,
        keys_dir=tmp_path / "keys",
        require_auth=False,
    )
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # Dashboard links to both 3D Global View and WebGL Explorer
        with urllib.request.urlopen(f"{base}/") as r:
            dash = r.read().decode("utf-8")
            assert 'href="/globe"' in dash
            assert 'href="/explorer"' in dash

        # /globe renders branded UI with Building, Rack Grid, 42U Rack, and Component Cutaway
        with urllib.request.urlopen(f"{base}/globe") as r:
            page = r.read().decode("utf-8")
            assert "G1-Manifest" in page
            assert "openDatacenterGridView" in page
            assert "serverComponentSvg" in page
            assert 'href="/explorer"' in page

        # Generate fast midmarket preset and verify building & 42U rack drill-down
        req_gen = urllib.request.Request(
            f"{base}/api/globe/generate",
            data=json.dumps({"preset": "midmarket", "seed": 42}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_gen) as r:
            g = json.loads(r.read())
            assert g["ok"] is True
            assert g["globe"]["kpis"]["total_nodes"] == 1000

        with urllib.request.urlopen(f"{base}/api/globe/site/nyc-hq/buildings") as r:
            b = json.loads(r.read())
            assert b["ok"] is True
            bldg = b["campus"]["buildings"][0]
            rack_id = bldg["racks"][0]["id"]

        with urllib.request.urlopen(
            f"{base}/api/globe/site/nyc-hq/building/{bldg['id']}/rack/{rack_id}"
        ) as r:
            rk = json.loads(r.read())
            assert rk["ok"] is True
            assert rk["rack"]["total_services"] > 0

        # Sign & Publish site slice into WebGL Explorer
        req_pub = urllib.request.Request(
            f"{base}/api/globe/publish",
            data=json.dumps({"site_id": "nyc-hq"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_pub) as r:
            pub = json.loads(r.read())
            assert pub["ok"] is True
            assert pub["explore_url"].startswith("/explorer?envelope=")
            assert pub["nodes"] > 20
    finally:
        server.shutdown()
        server.server_close()
