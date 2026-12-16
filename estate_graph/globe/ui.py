"""Interactive 3D Global Estate UI for G1-Manifest.

3D Globe -> Building Elevation -> Datacenter Rack Grid -> 42U Rack -> Server Components.
"""

from __future__ import annotations

import html as _html

from ..render import logo_data_uri


def render_globe_html(discovered_estates=()) -> str:
    logo_uri = logo_data_uri()
    logo_img = (
        f'<img src="{logo_uri}" alt="G1 Logo" style="width:36px;height:36px;object-fit:contain;border-radius:4px;">'
        if logo_uri
        else ""
    )
    estate_opts = ""
    if discovered_estates:
        opts = []
        for idx, est in enumerate(discovered_estates):
            sel = " selected" if idx == 0 else ""
            label = f"{est.estate_id} ({est.industry}, {est.size})"
            opts.append(
                f'<option value="estate:{_html.escape(est.estate_id, quote=True)}"{sel}>'
                f"{_html.escape(label)}</option>"
            )
        estate_opts = (
            '<optgroup label="Discovered Estates (Estate Factory)">'
            + "".join(opts)
            + "</optgroup>"
        )
    out = _GLOBE_HTML.replace("__LOGO_IMG__", logo_img).replace(
        "__DISCOVERED_ESTATE_OPTS__", estate_opts
    )
    if discovered_estates:
        out = out.replace(
            '<option value="f500" selected>', '<option value="f500">'
        )
    return out


_GLOBE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>G1-Manifest — Global 3D Estate View (F500 Enterprise Demo)</title>
<script src="https://unpkg.com/globe.gl@2.35.1/dist/globe.gl.min.js"></script>
<style>
:root {
  --bg: #f7f9fb; --surface: #ffffff; --subtle: #f1f5f9; --border: #d8e0e8;
  --text: #0f172a; --muted: #475569; --accent: #0284c7; --accent-text: #ffffff;
  --ok: #15803d; --warn: #b45309; --bad: #b91c1c; --sel: #e0f2fe;
}
html.dark {
  color-scheme: dark;
  --bg: #050a14; --surface: #0f172a; --subtle: #1e293b; --border: #1f2937;
  --text: #e5e7eb; --muted: #94a3b8; --accent: #38bdf8; --accent-text: #082f49;
  --ok: #4ade80; --warn: #fbbf24; --bad: #f87171; --sel: #172554;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); height: 100vh; display: flex; flex-direction: column; overflow: hidden; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 10px 18px; background: var(--surface); border-bottom: 1px solid var(--border); }
.brand h1 { margin: 0; font-size: 17px; }
.sub { font-size: 11.5px; color: var(--muted); }
.top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.btn-primary { background: var(--accent); color: var(--accent-text); border: none; padding: 6px 12px; border-radius: 6px; font-weight: 600; font-size: 12px; cursor: pointer; text-decoration: none; }
.btn-secondary { background: var(--subtle); color: var(--text); border: 1px solid var(--border); padding: 6px 10px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; text-decoration: none; }
.workspace { flex: 1; display: flex; min-height: 0; position: relative; }
.left-rail { width: 320px; min-width: 280px; background: var(--surface); border-right: 1px solid var(--border); padding: 12px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; font-size: 12.5px; z-index: 2; }
.right-drawer { width: 370px; min-width: 300px; background: var(--surface); border-left: 1px solid var(--border); padding: 12px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; font-size: 12.5px; z-index: 2; }
.right-drawer[hidden] { display: none; }
.globe-stage { flex: 1; position: relative; overflow: hidden; background: var(--bg); }
#globe-viz { width: 100%; height: 100%; }
.card { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px; }
.card h3 { margin: 0 0 8px; font-size: 13px; color: var(--accent); }
.stat-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 6px; }
.stat { background: var(--surface); padding: 6px 8px; border-radius: 6px; border: 1px solid var(--border); }
.stat .k { font-size: 10.5px; color: var(--muted); }
.stat .v { font-size: 15px; font-weight: 700; }
.row { display: flex; gap: 8px; margin-bottom: 8px; align-items: center; }
.row select, .row input[type="number"] { flex: 1; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 5px; padding: 5px 8px; font-size: 12px; }
.checks { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 8px; font-size: 11.5px; color: var(--muted); }
.list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 5px; max-height: 240px; overflow-y: auto; }
.list li { padding: 7px 8px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); cursor: pointer; font-size: 12px; display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.list li:hover, .list li.active { border-color: var(--accent); background: var(--sel); }
.pill { font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 999px; text-transform: uppercase; }
.pill-high { background: rgba(239,68,68,0.18); color: var(--bad); }
.pill-med { background: rgba(245,158,11,0.18); color: var(--warn); }
.pill-ok { background: rgba(34,197,94,0.16); color: var(--ok); }
.pill-bu { background: var(--subtle); color: var(--text); border: 1px solid var(--border); cursor: pointer; padding: 3px 8px; }
.pill-bu.active { background: var(--accent); color: var(--accent-text); border-color: var(--accent); }
.chips { display: flex; flex-wrap: wrap; gap: 5px; }
.legend { position: absolute; left: 12px; bottom: 12px; background: var(--surface); border: 1px solid var(--border); padding: 7px 11px; border-radius: 8px; font-size: 11.5px; display: flex; gap: 12px; align-items: center; z-index: 3; }
.dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 4px; }
/* Building & 42U Rack Drill-Down Overlay */
.drill-overlay { position: absolute; inset: 0; background: var(--bg); z-index: 5; display: flex; flex-direction: column; overflow: hidden; }
.drill-overlay[hidden] { display: none; }
.crumb-bar { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 16px; background: var(--surface); border-bottom: 1px solid var(--border); font-size: 12.5px; }
.crumbs { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.crumb { background: var(--subtle); color: var(--text); border: 1px solid var(--border); padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer; }
.crumb:hover { border-color: var(--accent); color: var(--accent); }
.crumb.current { background: var(--accent); color: var(--accent-text); border-color: var(--accent); cursor: default; }
.crumb-sep { color: var(--muted); font-weight: 700; }
.drill-body { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
.stage-title { display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 8px; }
.stage-title h2 { margin: 0; font-size: 16px; }
.stage-title .hint { font-size: 12px; color: var(--muted); }
.svg-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
.svg-card svg { width: 100%; height: auto; display: block; }
.svg-interactive { cursor: pointer; transition: filter 0.15s, transform 0.15s; }
.svg-interactive:hover { filter: brightness(1.12); }
.bldg-cards-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }
.bldg-summary-card { background: var(--surface); border: 1px solid var(--border); border-radius: 9px; padding: 12px; cursor: pointer; display: flex; flex-direction: column; gap: 6px; transition: border-color 0.15s, transform 0.1s; }
.bldg-summary-card:hover { border-color: var(--accent); transform: translateY(-2px); background: var(--sel); }
.bldg-summary-card.high_risk { border-left: 4px solid #ef4444; }
.bldg-summary-card.drift { border-left: 4px solid #f59e0b; }
.bldg-summary-card.healthy { border-left: 4px solid #22c55e; }
/* 42U Cabinet Elevation + Component Cutaway */
.rack-layout { display: grid; grid-template-columns: minmax(340px, 430px) 1fr; gap: 18px; align-items: start; }
@media (max-width: 980px) { .rack-layout { grid-template-columns: 1fr; } }
.cabinet { background: #0b1120; color: #e2e8f0; border: 2px solid #334155; border-radius: 10px; padding: 10px; box-shadow: 0 8px 24px rgba(0,0,0,0.22); }
.cabinet-hdr { display: flex; justify-content: space-between; align-items: center; padding-bottom: 8px; margin-bottom: 8px; border-bottom: 1px solid #1e293b; font-size: 12px; font-weight: 700; color: #94a3b8; }
.u-list { display: flex; flex-direction: column; gap: 3px; }
.u-unit { display: grid; grid-template-columns: 44px 10px 68px 1fr auto; align-items: center; gap: 8px; padding: 5px 8px; border-radius: 5px; background: #1e293b; border: 1px solid #334155; cursor: pointer; font-size: 11.5px; }
.u-unit:hover { border-color: #38bdf8; background: #172554; }
.u-unit.active { border-color: #38bdf8; box-shadow: 0 0 0 1px #38bdf8; background: #172554; }
.u-unit.tor { background: #0f2942; border-color: #0284c7; cursor: default; }
.u-unit.high_risk { border-color: #ef4444; background: rgba(127, 29, 29, 0.55); }
.u-unit.drift { border-color: #f59e0b; background: rgba(120, 53, 15, 0.45); }
.u-num { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10.5px; color: #94a3b8; }
.bezel { display: flex; gap: 2px; align-items: center; }
.bay { width: 7px; height: 14px; border-radius: 1.5px; background: #0f172a; border: 1px solid #475569; }
.bay.port { width: 5px; height: 8px; background: #0284c7; border-color: #38bdf8; }
.led { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; box-shadow: 0 0 6px #22c55e; }
.u-unit.high_risk .led { background: #ef4444; box-shadow: 0 0 8px #ef4444; animation: pulse 1.2s infinite; }
.u-unit.drift .led { background: #f59e0b; box-shadow: 0 0 6px #f59e0b; }
.u-unit.tor .led { background: #38bdf8; box-shadow: 0 0 6px #38bdf8; }
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
.u-meta { font-size: 10.5px; color: #94a3b8; }
.chassis-panel { display: flex; flex-direction: column; gap: 12px; }
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <div style="display:flex;align-items:center;gap:10px;">__LOGO_IMG__<div><h1>G1-Manifest · Global 3D Estate View</h1><div class="sub">G1163RT Security Labs · 3D Globe → Building Elevation → Datacenter Rack Grid → 42U Rack → Components</div></div></div>
  </div>
  <div class="top-actions">
    <button type="button" class="btn-primary" id="btn-publish-webgl">Sign &amp; Open in WebGL</button>
    <a class="btn-secondary" href="/explorer">WebGL Explorer</a>
    <a class="btn-secondary" href="/">Dashboard</a>
    <a class="btn-secondary" href="/api/globe/export/graph.json" download>graph.json</a>
    <a class="btn-secondary" href="/api/globe/export/declared.json" download>declared.json</a>
    <button type="button" class="btn-secondary" id="btn-reset-cam">Reset Globe</button>
    <button type="button" class="btn-secondary" id="btn-theme">Dark</button>
  </div>
</header>

<main class="workspace">
  <aside class="left-rail">
    <div class="card">
      <h3>Estate Scale &amp; Scenarios</h3>
      <div class="row">
        <select id="sel-preset">
          __DISCOVERED_ESTATE_OPTS__
          <option value="midmarket">Mid-Market (1,000 nodes)</option>
          <option value="enterprise">Enterprise (5,000 nodes)</option>
          <option value="f500" selected>Fortune 500 (15,000 nodes)</option>
          <option value="mega">Global Mega-Corp (25,000 nodes)</option>
        </select>
        <input type="number" id="inp-seed" value="42" min="1" style="max-width:74px" title="Deterministic Seed">
      </div>
      <div class="checks">
        <label><input type="checkbox" id="sc-shadow" checked> Shadow AI/SaaS</label>
        <label><input type="checkbox" id="sc-exfil" checked> 2 a.m. Exfil IP</label>
        <label><input type="checkbox" id="sc-failover" checked> DR Failover Drift</label>
        <label><input type="checkbox" id="sc-stale" checked> Stale Legacy Links</label>
      </div>
      <button type="button" class="btn-primary" id="btn-generate" style="width:100%">Generate F500 Estate</button>
    </div>

    <div class="card">
      <h3>Global Estate KPIs</h3>
      <div class="stat-grid" id="kpi-grid"></div>
    </div>

    <div class="card">
      <h3>Global Locations (Click to Fly &amp; Drill)</h3>
      <ul class="list" id="site-list"></ul>
    </div>
  </aside>

  <section class="globe-stage">
    <div id="globe-viz"></div>
    <div class="drill-overlay" id="drill-overlay" hidden>
      <div class="crumb-bar">
        <div class="crumbs" id="drill-crumbs"></div>
        <button type="button" class="btn-secondary" id="btn-back-globe">← Back to 3D Globe</button>
      </div>
      <div class="drill-body" id="drill-body"></div>
    </div>
    <div class="legend">
      <span><i class="dot" style="background:#22c55e"></i>Confirmed WAN</span>
      <span><i class="dot" style="background:#f59e0b"></i>Drift / Low-Freq</span>
      <span><i class="dot" style="background:#ef4444"></i>High-Risk / Rogue</span>
      <span id="gen-status" style="color:var(--muted)">Loading globe...</span>
    </div>
  </section>

  <aside class="right-drawer" id="site-drawer" hidden>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 id="sd-title" style="margin:0">Site Detail</h3>
        <button type="button" class="btn-secondary" id="btn-close-drawer">Close</button>
      </div>
      <div id="sd-meta" style="color:var(--muted);font-size:11.5px;margin:6px 0 8px;"></div>
      <div class="row" style="margin-bottom:6px;" id="sd-enter-row">
        <button type="button" class="btn-primary" id="btn-enter-buildings" style="width:100%">Enter Buildings &amp; 42U Racks →</button>
      </div>
      <div class="row" style="margin-bottom:0;">
        <button type="button" class="btn-secondary" id="sd-open-webgl" style="flex:1;text-align:center;">Sign &amp; Open in WebGL</button>
        <a class="btn-secondary" id="sd-exp-graph" href="#" download style="flex:1;text-align:center;">Site graph.json</a>
        <a class="btn-secondary" id="sd-exp-decl" href="#" download style="flex:1;text-align:center;">Site declared.json</a>
      </div>
    </div>

    <div class="card" id="sd-bldg-card">
      <h3>Buildings / Data Halls (Click to Drill)</h3>
      <ul class="list" id="sd-buildings" style="max-height:140px;"></ul>
    </div>

    <div class="card">
      <h3>Business Units at Location</h3>
      <div class="chips" id="sd-bus"></div>
    </div>

    <div class="card">
      <h3>Findings Touching Location</h3>
      <ul class="list" id="sd-findings" style="max-height:150px;"></ul>
    </div>

    <div class="card">
      <h3>Cross-Site WAN Flows (Click Peer to Fly)</h3>
      <ul class="list" id="sd-peers" style="max-height:150px;"></ul>
    </div>

    <div class="card">
      <h3 id="sd-svc-hdr">Services at Location</h3>
      <ul class="list" id="sd-services" style="max-height:190px;"></ul>
    </div>
  </aside>
</main>

<script>
(function() {
  let globe = null;
  let globeData = null;
  let activeSiteId = null;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  function isDark() { return document.documentElement.classList.contains("dark"); }

  function applyThemeToGlobe() {
    if (!globe) return;
    const dark = isDark();
    globe
      .backgroundColor(dark ? "#050a14" : "#eef4fa")
      .globeImageUrl(dark
        ? "https://unpkg.com/three-globe/example/img/earth-night.jpg"
        : "https://unpkg.com/three-globe/example/img/earth-blue-marble.jpg")
      .atmosphereColor(dark ? "#38bdf8" : "#0284c7");
  }

  function initTheme() {
    try { if (localStorage.getItem("g1_manifest_theme") === "dark") document.documentElement.classList.add("dark"); } catch (_) {}
    const btn = document.getElementById("btn-theme");
    const sync = () => { btn.textContent = isDark() ? "Light" : "Dark"; };
    sync();
    btn.onclick = () => {
      const d = document.documentElement.classList.toggle("dark");
      try { localStorage.setItem("g1_manifest_theme", d ? "dark" : "light"); } catch (_) {}
      sync();
      applyThemeToGlobe();
    };
  }

  function pointColor(p) {
    if (p.site_type === "rogue") return "#ef4444";
    if (p.finding_count > 0) return "#f59e0b";
    if (p.site_type === "cloud") return "#0284c7";
    if (p.site_type === "hq") return "#16a34a";
    if (p.site_type === "external") return "#9333ea";
    return "#38bdf8";
  }

  function arcColor(a) {
    if (a.status === "high_risk") return ["#ef4444", "#fca5a5"];
    if (a.status === "drift" || a.status === "low_frequency") return ["#f59e0b", "#fde68a"];
    return ["#22c55e", "#38bdf8"];
  }

  function initGlobe() {
    const el = document.getElementById("globe-viz");
    if (typeof Globe === "undefined") {
      el.innerHTML = '<div style="padding:32px;color:var(--muted)">Globe.GL CDN unavailable offline — use the Global Locations list on the left to drill into any site and export Manifest JSON files.</div>';
      return;
    }
    globe = Globe()(el)
      .bumpImageUrl("https://unpkg.com/three-globe/example/img/earth-topology.png")
      .pointLat("lat")
      .pointLng("lng")
      .pointAltitude(p => Math.min(0.28, 0.03 + Math.log10((p.node_count || 1) + 1) * 0.055))
      .pointRadius(p => p.site_type === "hq" ? 0.65 : 0.48)
      .pointColor(pointColor)
      .pointLabel(p => `<div style="background:#0f172a;color:#f8fafc;padding:6px 10px;border-radius:6px;font-size:12px;">
        <strong>${esc(p.name)}</strong><br>
        ${esc(p.region)} · ${esc(p.substrate)} · ${p.node_count.toLocaleString()} nodes<br>
        ${p.finding_count ? `<span style="color:#fca5a5">${p.finding_count} finding(s)</span>` : `<span style="color:#86efac">Clean</span>`}
      </div>`)
      .onPointClick(p => drillSite(p.id))
      .arcStartLat("startLat")
      .arcStartLng("startLng")
      .arcEndLat("endLat")
      .arcEndLng("endLng")
      .arcColor(arcColor)
      .arcDashLength(0.45)
      .arcDashGap(0.2)
      .arcDashAnimateTime(2600)
      .arcStroke(a => Math.min(1.6, 0.35 + Math.log10((a.flow_count || 1) + 1) * 0.25))
      .arcLabel(a => `${esc(a.source_name)} → ${esc(a.target_name)} (${a.flow_count.toLocaleString()} flows, ${a.status})`);

    applyThemeToGlobe();
    globe.pointOfView({ lat: 30, lng: -20, altitude: 2.2 }, 0);
    window.addEventListener("resize", () => {
      globe.width(el.clientWidth).height(el.clientHeight);
    });
    globe.width(el.clientWidth).height(el.clientHeight);
  }

  function renderGlobeData(data) {
    globeData = data;
    const k = data.kpis;
    document.getElementById("kpi-grid").innerHTML = `
      <div class="stat"><div class="k">Total Nodes</div><div class="v">${k.total_nodes.toLocaleString()}</div></div>
      <div class="stat"><div class="k">Total Edges</div><div class="v">${k.total_edges.toLocaleString()}</div></div>
      <div class="stat"><div class="k">Global Sites</div><div class="v">${k.total_sites}</div></div>
      <div class="stat"><div class="k">Findings (High)</div><div class="v">${k.total_findings} (${k.high_severity_findings})</div></div>
    `;
    document.getElementById("gen-status").textContent =
      `${data.graph_id} · generated in ${data.generation_ms} ms`;

    const ul = document.getElementById("site-list");
    ul.innerHTML = data.points.map(p => `
      <li data-site="${esc(p.id)}" class="${p.id === activeSiteId ? "active" : ""}">
        <span><strong>${esc(p.name)}</strong><br><span style="color:var(--muted);font-size:11px">${esc(p.region)} · ${esc(p.substrate)} · ${p.node_count.toLocaleString()} nodes</span></span>
        ${p.finding_count ? `<span class="pill ${p.site_type==="rogue"?"pill-high":"pill-med"}">${p.finding_count}</span>` : `<span class="pill pill-ok">OK</span>`}
      </li>
    `).join("");
    ul.querySelectorAll("li[data-site]").forEach(li => {
      li.onclick = () => drillSite(li.dataset.site);
    });

    if (globe) {
      globe.pointsData(data.points).arcsData(data.arcs);
    }
  }

  async function drillSite(siteId, bu) {
    activeSiteId = siteId;
    document.querySelectorAll("#site-list li").forEach(li => {
      li.classList.toggle("active", li.dataset.site === siteId);
    });
    const pt = globeData && globeData.points.find(p => p.id === siteId);
    if (pt && globe) {
      globe.pointOfView({ lat: pt.lat, lng: pt.lng, altitude: 1.35 }, 900);
    }
    const url = `/api/globe/site/${encodeURIComponent(siteId)}` + (bu ? `?bu=${encodeURIComponent(bu)}` : "");
    const resp = await fetch(url);
    const json = await resp.json();
    if (!json.ok) return;
    const d = json.detail;
    document.getElementById("site-drawer").hidden = false;
    document.getElementById("sd-title").textContent = d.site.name;
    document.getElementById("sd-meta").textContent =
      `${d.site.city}, ${d.site.country} (${d.site.region}) · ${d.site.substrate} · ${d.total_nodes.toLocaleString()} nodes`;
    document.getElementById("sd-open-webgl").onclick = () => publishToWebGL(siteId);
    document.getElementById("sd-exp-graph").href = `/api/globe/export/graph.json?site=${encodeURIComponent(siteId)}`;
    document.getElementById("sd-exp-decl").href = `/api/globe/export/declared.json?site=${encodeURIComponent(siteId)}`;

    const bldgs = d.buildings || [];
    document.getElementById("sd-enter-row").hidden = bldgs.length === 0;
    document.getElementById("sd-bldg-card").hidden = bldgs.length === 0;
    document.getElementById("btn-enter-buildings").onclick = () => openBuildingsView(siteId);
    const bEl = document.getElementById("sd-buildings");
    bEl.innerHTML = bldgs.map(b => `
      <li data-bldg="${esc(b.id)}">
        <span><strong>${esc(b.name)}</strong><br><span style="color:var(--muted);font-size:11px">${esc(b.hall)} · ${b.rack_count} racks · ${b.node_count} svcs</span></span>
        ${b.finding_count ? `<span class="pill ${b.high_findings?"pill-high":"pill-med"}">${b.finding_count}</span>` : `<span class="pill pill-ok">OK</span>`}
      </li>
    `).join("");
    bEl.querySelectorAll("li[data-bldg]").forEach(li => {
      li.onclick = () => openDatacenterGridView(siteId, li.dataset.bldg);
    });

    const busEl = document.getElementById("sd-bus");
    busEl.innerHTML = `<span class="pill pill-bu ${!d.selected_bu ? "active" : ""}" data-bu="">All (${d.total_nodes})</span>` +
      d.business_units.map(b =>
        `<span class="pill pill-bu ${d.selected_bu === b.id ? "active" : ""}" data-bu="${esc(b.id)}">${esc(b.id)} (${b.node_count})</span>`
      ).join("");
    busEl.querySelectorAll("[data-bu]").forEach(el => {
      el.onclick = () => drillSite(siteId, el.dataset.bu || null);
    });

    const fEl = document.getElementById("sd-findings");
    fEl.innerHTML = d.findings.length
      ? d.findings.map(f => `<li><span><strong>${esc(f.scenario)}</strong><br><span style="color:var(--muted);font-size:11px">${esc(f.source)} → ${esc(f.target)}</span></span><span class="pill ${f.severity==="high"?"pill-high":"pill-med"}">${esc(f.severity)}</span></li>`).join("")
      : `<li><span style="color:var(--muted)">No findings at this location.</span></li>`;

    const pEl = document.getElementById("sd-peers");
    pEl.innerHTML = d.cross_site_flows.length
      ? d.cross_site_flows.map(x => `<li data-peer="${esc(x.peer_site)}"><span><strong>${esc(x.peer_name)}</strong><br><span style="color:var(--muted);font-size:11px">${esc(x.direction)}</span></span><span>${x.flow_count.toLocaleString()} flows</span></li>`).join("")
      : `<li><span style="color:var(--muted)">No cross-site flows.</span></li>`;
    pEl.querySelectorAll("li[data-peer]").forEach(li => {
      li.onclick = () => drillSite(li.dataset.peer);
    });

    document.getElementById("sd-svc-hdr").textContent =
      `Services (${d.filtered_nodes_count.toLocaleString()} total, showing first ${d.sample_services.length})`;
    document.getElementById("sd-services").innerHTML = d.sample_services.map(s =>
      `<li ${s.building && s.rack ? `data-jump-bldg="${esc(s.building)}" data-jump-rack="${esc(s.rack)}" data-jump-u="${esc(s.u_slot || "")}"` : ""}><span><strong>${esc(s.id)}</strong><br><span style="color:var(--muted);font-size:11px">${esc(s.business_unit)} · ${esc(s.tier)}${s.rack ? ` · ${esc(s.rack)} U${s.u_slot}` : ""}</span></span><span style="font-size:11px;color:var(--muted)">${esc(s.kind)}</span></li>`
    ).join("");
    document.querySelectorAll("#sd-services li[data-jump-rack]").forEach(li => {
      li.onclick = () => openRackView(siteId, li.dataset.jumpBldg, li.dataset.jumpRack, Number(li.dataset.jumpU) || null);
    });
  }

  function closeDrillOverlay() {
    document.getElementById("drill-overlay").hidden = true;
    if (globe) {
      const el = document.getElementById("globe-viz");
      globe.width(el.clientWidth).height(el.clientHeight);
    }
  }

  function setCrumbs(items) {
    const bar = document.getElementById("drill-crumbs");
    bar.innerHTML = items.map((it, i) => {
      const isLast = i === items.length - 1;
      const sep = i > 0 ? '<span class="crumb-sep">›</span>' : "";
      return `${sep}<button type="button" class="crumb ${isLast ? "current" : ""}" data-cidx="${i}">${esc(it.label)}</button>`;
    }).join("");
    bar.querySelectorAll("button[data-cidx]").forEach(btn => {
      const idx = Number(btn.dataset.cidx);
      if (items[idx] && items[idx].onClick) btn.onclick = items[idx].onClick;
    });
  }

  function statusHex(st) {
    if (st === "high_risk") return "#ef4444";
    if (st === "drift") return "#f59e0b";
    return "#22c55e";
  }

  let cachedCampus = null;

  async function fetchCampus(siteId) {
    if (cachedCampus && cachedCampus.site.id === siteId) return cachedCampus;
    const resp = await fetch(`/api/globe/site/${encodeURIComponent(siteId)}/buildings`);
    const json = await resp.json();
    if (!json.ok) return null;
    cachedCampus = json.campus;
    return cachedCampus;
  }

  async function openBuildingsView(siteId) {
    const c = await fetchCampus(siteId);
    if (!c) return;
    document.getElementById("drill-overlay").hidden = false;
    setCrumbs([
      { label: "Global 3D Globe", onClick: closeDrillOverlay },
      { label: `${c.site.name} — Building Elevation`, onClick: null },
    ]);

    const body = document.getElementById("drill-body");
    if (!c.buildings.length) {
      body.innerHTML = `<div class="card"><h3>External Endpoint</h3><p style="color:var(--muted)">${esc(c.site.name)} is an external SaaS/partner endpoint with no internal physical buildings or racks.</p></div>`;
      return;
    }

    const n = c.buildings.length;
    const svgW = 920, svgH = 340, groundY = 278;
    const slotW = Math.min(260, Math.floor((svgW - 80) / n) - 24);
    const totalW = n * slotW + (n - 1) * 32;
    const startX = Math.round((svgW - totalW) / 2);
    const isHQ = c.site.site_type === "hq";

    const bldgSvgs = c.buildings.map((b, idx) => {
      const x = startX + idx * (slotW + 32);
      const h = isHQ ? (idx === 0 ? 195 : 165) : 138;
      const y = groundY - h;
      const col = statusHex(b.status);
      const floors = isHQ ? 6 : 3;
      const floorH = Math.floor((h - 58) / floors);
      let winSvg = "";
      for (let f = 0; f < floors; f++) {
        const fy = y + 16 + f * floorH;
        const cols = 4;
        const ww = Math.floor((slotW - 36 - (cols - 1) * 8) / cols);
        for (let k = 0; k < cols; k++) {
          const wx = x + 18 + k * (ww + 8);
          winSvg += `<rect x="${wx}" y="${fy}" width="${ww}" height="${Math.max(8, floorH - 9)}" rx="2" fill="#1e3a5f" stroke="#38bdf8" stroke-opacity="0.35" stroke-width="0.8"/>`;
        }
      }
      // Cutaway Data Hall bay at base of building with labeled, clickable racks
      const bayH = 44;
      const bayY = groundY - bayH - 4;
      const miniRacks = Math.min(8, b.rack_count);
      const innerW = slotW - 24;
      const stepX = innerW / Math.max(1, miniRacks);
      const mrW = Math.min(24, Math.floor(stepX - 4));
      let mrSvg = "";
      for (let m = 0; m < miniRacks; m++) {
        const rObj = b.racks[m];
        const rid = rObj ? rObj.id : `R0${m + 1}`;
        const rc = rObj ? statusHex(rObj.status) : "#22c55e";
        const rx = Math.round(x + 12 + m * stepX + (stepX - mrW) / 2);
        mrSvg += `<g class="svg-interactive" data-quick-bldg="${esc(b.id)}" data-quick-rack="${esc(rid)}">` +
                 `<title>${esc(b.name)} · Rack ${esc(rid)}${rObj && rObj.finding_count ? ` (${rObj.finding_count} finding(s))` : " (Clean)"}</title>` +
                 `<rect x="${rx}" y="${bayY + 6}" width="${mrW}" height="32" rx="2" fill="#0f172a" stroke="${rc}" stroke-width="1.3"/>` +
                 `<circle cx="${rx + mrW / 2}" cy="${bayY + 13}" r="2.2" fill="${rc}"/>` +
                 `<text x="${rx + mrW / 2}" y="${bayY + 31}" text-anchor="middle" fill="#e2e8f0" font-size="7.5" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">${esc(rid)}</text>` +
                 `</g>`;
      }
      return `
        <g class="svg-interactive" data-enter-bldg="${esc(b.id)}">
          <!-- Rooftop HVAC / Chiller + Status Beacon -->
          <rect x="${x + 18}" y="${y - 14}" width="46" height="14" rx="2" fill="#334155" stroke="#475569"/>
          <rect x="${x + slotW - 58}" y="${y - 10}" width="36" height="10" rx="2" fill="#334155" stroke="#475569"/>
          <line x1="${x + slotW / 2}" y1="${y}" x2="${x + slotW / 2}" y2="${y - 22}" stroke="#94a3b8" stroke-width="2"/>
          <circle cx="${x + slotW / 2}" cy="${y - 24}" r="5" fill="${col}"/>
          <!-- Main Building Shell -->
          <rect x="${x}" y="${y}" width="${slotW}" height="${h}" rx="5" fill="#0f172a" stroke="${col}" stroke-width="2.2"/>
          ${winSvg}
          <!-- Cutaway Data Hall Floor -->
          <rect x="${x + 8}" y="${bayY}" width="${slotW - 16}" height="${bayH}" rx="3" fill="#020617" stroke="#38bdf8" stroke-opacity="0.6" stroke-width="1"/>
          ${mrSvg}
          <!-- Building Labels -->
          <text x="${x + slotW / 2}" y="${groundY + 20}" text-anchor="middle" fill="currentColor" font-size="12.5" font-weight="700">${esc(b.name.split("—")[0].trim())}</text>
          <text x="${x + slotW / 2}" y="${groundY + 36}" text-anchor="middle" fill="#64748b" font-size="11">${esc(b.hall)} · ${b.rack_count} Racks · ${b.node_count} Svcs</text>
          <text x="${x + slotW / 2}" y="${groundY + 51}" text-anchor="middle" fill="${col}" font-size="11" font-weight="700">${b.finding_count ? `${b.finding_count} FINDING(S)` : "ALL RACKS CLEAN"}</text>
        </g>`;
    }).join("");

    // Underground dark-fiber conduit connecting buildings
    let fiberSvg = "";
    if (n > 1) {
      fiberSvg = `<line x1="${startX + slotW / 2}" y1="${groundY + 5}" x2="${startX + (n - 1) * (slotW + 32) + slotW / 2}" y2="${groundY + 5}" stroke="#0284c7" stroke-width="2.5" stroke-dasharray="6 4"/>`;
    }

    body.innerHTML = `
      <div class="stage-title">
        <h2>${esc(c.site.name)} — Campus Building Elevation</h2>
        <span class="hint">Click any building elevation or card below to open its labeled Datacenter Rack Grid</span>
      </div>
      <div class="svg-card">
        <svg viewBox="0 0 ${svgW} ${svgH}" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <linearGradient id="skyGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#0284c7" stop-opacity="0.10"/>
              <stop offset="100%" stop-color="#0284c7" stop-opacity="0.01"/>
            </linearGradient>
          </defs>
          <rect x="0" y="0" width="${svgW}" height="${groundY}" rx="8" fill="url(#skyGrad)"/>
          <line x1="20" y1="${groundY}" x2="${svgW - 20}" y2="${groundY}" stroke="#475569" stroke-width="2"/>
          ${fiberSvg}
          ${bldgSvgs}
        </svg>
      </div>
      <div class="bldg-cards-row">
        ${c.buildings.map(b => `
          <div class="bldg-summary-card ${esc(b.status)}" data-enter-bldg="${esc(b.id)}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
              <strong>${esc(b.name)}</strong>
              ${b.finding_count ? `<span class="pill ${b.high_findings?"pill-high":"pill-med"}">${b.finding_count}</span>` : `<span class="pill pill-ok">OK</span>`}
            </div>
            <div style="font-size:11.5px;color:var(--muted)">${esc(b.hall)} · ${b.rows.join(" &amp; ")} · ${b.rack_count} × 42U Racks</div>
            <div style="font-size:11.5px;color:var(--accent);font-weight:600">Open Datacenter Rack Grid →</div>
          </div>
        `).join("")}
      </div>`;

    body.querySelectorAll("[data-enter-bldg]").forEach(el => {
      el.onclick = () => openDatacenterGridView(siteId, el.dataset.enterBldg);
    });
    body.querySelectorAll("[data-quick-rack]").forEach(el => {
      el.onclick = ev => {
        ev.stopPropagation();
        openRackView(siteId, el.dataset.quickBldg, el.dataset.quickRack);
      };
    });
  }

  async function openDatacenterGridView(siteId, buildingId) {
    const c = await fetchCampus(siteId);
    if (!c) return;
    const b = c.buildings.find(x => x.id === buildingId) || c.buildings[0];
    if (!b) return;
    document.getElementById("drill-overlay").hidden = false;
    setCrumbs([
      { label: "Global 3D Globe", onClick: closeDrillOverlay },
      { label: c.site.name, onClick: () => openBuildingsView(siteId) },
      { label: `${b.name} — Datacenter Rack Grid`, onClick: null },
    ]);

    const byRow = {};
    b.racks.forEach(r => { (byRow[r.row] = byRow[r.row] || []).push(r); });
    const rowNames = Object.keys(byRow);
    const maxCols = Math.max(...rowNames.map(rn => byRow[rn].length), 1);

    const svgW = 920, svgH = 470;
    const hallX = 86, hallY = 66, hallW = 748, hallH = 356;

    // Raised floor 2ft grid pattern
    let gridLines = "";
    for (let gx = hallX + 24; gx < hallX + hallW; gx += 24) {
      gridLines += `<line x1="${gx}" y1="${hallY}" x2="${gx}" y2="${hallY + hallH}" stroke="#64748b" stroke-opacity="0.14" stroke-width="1"/>`;
    }
    for (let gy = hallY + 24; gy < hallY + hallH; gy += 24) {
      gridLines += `<line x1="${hallX}" y1="${gy}" x2="${hallX + hallW}" y2="${gy}" stroke="#64748b" stroke-opacity="0.14" stroke-width="1"/>`;
    }

    const rowY = [hallY + 56, hallY + 216];
    const rackW = Math.min(136, Math.floor((hallW - 110) / maxCols) - 18);
    const rackH = 88;
    const totalRowW = maxCols * rackW + (maxCols - 1) * 18;
    const rowStartX = hallX + Math.round((hallW - totalRowW) / 2);

    let racksSvg = "";
    rowNames.slice(0, 2).forEach((rn, rIdx) => {
      const ry = rowY[rIdx];
      racksSvg += `<text x="${hallX + 14}" y="${ry + rackH / 2 + 4}" fill="#64748b" font-size="11.5" font-weight="700">${esc(rn.toUpperCase())}</text>`;
      byRow[rn].forEach((r, cIdx) => {
        const rx = rowStartX + cIdx * (rackW + 18);
        const col = statusHex(r.status);
        const pct = Math.min(100, Math.round((r.used_u / r.height_u) * 100));
        const fillW = Math.round(((rackW - 20) * pct) / 100);
        racksSvg += `
          <g class="svg-interactive" data-open-rack="${esc(r.id)}">
            <rect x="${rx}" y="${ry}" width="${rackW}" height="${rackH}" rx="7" fill="#0f172a" stroke="${col}" stroke-width="2.2"/>
            <!-- Top bezel bar -->
            <rect x="${rx + 2}" y="${ry + 2}" width="${rackW - 4}" height="22" rx="5" fill="#1e293b"/>
            <text x="${rx + 10}" y="${ry + 17}" fill="#f8fafc" font-size="12.5" font-weight="700">${esc(r.id)}</text>
            <circle cx="${rx + rackW - 14}" cy="${ry + 13}" r="4.5" fill="${col}"/>
            <!-- Stats -->
            <text x="${rx + 10}" y="${ry + 41}" fill="#cbd5e1" font-size="11">${r.host_count} hosts · ${r.node_count} svcs</text>
            <text x="${rx + 10}" y="${ry + 56}" fill="${col}" font-size="10.5" font-weight="700">${r.finding_count ? `${r.finding_count} FINDING(S)` : "CLEAN · 42U"}</text>
            <!-- U-Fill Bar -->
            <rect x="${rx + 10}" y="${ry + 66}" width="${rackW - 20}" height="7" rx="3" fill="#1e293b"/>
            <rect x="${rx + 10}" y="${ry + 66}" width="${fillW}" height="7" rx="3" fill="${col}"/>
            <text x="${rx + rackW - 10}" y="${ry + 83}" text-anchor="end" fill="#94a3b8" font-size="9.5">${r.used_u}U / ${r.height_u}U</text>
          </g>`;
      });
    });

    const coldY = rowY[0] + rackH + 10;
    const coldH = rowY[1] - coldY - 10;

    const body = document.getElementById("drill-body");
    body.innerHTML = `
      <div class="stage-title">
        <h2>${esc(b.name)} — Labeled Datacenter Rack Grid (${esc(b.hall)})</h2>
        <span class="hint">Click any 42U rack cabinet on the raised-floor plan to inspect its front-panel elevation &amp; components</span>
      </div>
      <div class="svg-card">
        <svg viewBox="0 0 ${svgW} ${svgH}" xmlns="http://www.w3.org/2000/svg">
          <!-- Outer Data Hall Wall -->
          <rect x="${hallX}" y="${hallY}" width="${hallW}" height="${hallH}" rx="8" fill="#0b1120" fill-opacity="0.06" stroke="#475569" stroke-width="2.5"/>
          ${gridLines}
          <!-- North Wall: CRAC Cooling Units -->
          <rect x="${hallX + 120}" y="18" width="140" height="36" rx="5" fill="#0f2942" stroke="#38bdf8" stroke-width="1.5"/>
          <text x="${hallX + 190}" y="40" text-anchor="middle" fill="#e0f2fe" font-size="11" font-weight="700">CRAC-01 (COOLING)</text>
          <rect x="${hallX + hallW - 260}" y="18" width="140" height="36" rx="5" fill="#0f2942" stroke="#38bdf8" stroke-width="1.5"/>
          <text x="${hallX + hallW - 190}" y="40" text-anchor="middle" fill="#e0f2fe" font-size="11" font-weight="700">CRAC-02 (COOLING)</text>
          <!-- West Wall: MDF / Core Fiber -->
          <rect x="14" y="${hallY + 110}" width="58" height="136" rx="5" fill="#1e1b4b" stroke="#818cf8" stroke-width="1.5"/>
          <text x="43" y="${hallY + 174}" text-anchor="middle" fill="#e0e7ff" font-size="10.5" font-weight="700">MDF</text>
          <text x="43" y="${hallY + 190}" text-anchor="middle" fill="#a5b4fc" font-size="9.5">FIBER</text>
          <!-- East Wall: Dual PDU / UPS -->
          <rect x="${hallX + hallW + 14}" y="${hallY + 70}" width="58" height="86" rx="5" fill="#3f1d0d" stroke="#f59e0b" stroke-width="1.5"/>
          <text x="${hallX + hallW + 43}" y="${hallY + 117}" text-anchor="middle" fill="#fef3c7" font-size="10.5" font-weight="700">PDU-A</text>
          <rect x="${hallX + hallW + 14}" y="${hallY + 196}" width="58" height="86" rx="5" fill="#3f1d0d" stroke="#f59e0b" stroke-width="1.5"/>
          <text x="${hallX + hallW + 43}" y="${hallY + 243}" text-anchor="middle" fill="#fef3c7" font-size="10.5" font-weight="700">PDU-B</text>
          <!-- Hot Aisles -->
          <rect x="${rowStartX}" y="${hallY + 14}" width="${totalRowW}" height="32" rx="4" fill="#ef4444" fill-opacity="0.08" stroke="#ef4444" stroke-opacity="0.25" stroke-dasharray="4 4"/>
          <text x="${rowStartX + totalRowW / 2}" y="${hallY + 34}" text-anchor="middle" fill="#ef4444" font-size="10.5" font-weight="700">HOT AISLE (EXHAUST)</text>
          <rect x="${rowStartX}" y="${rowY[1] + rackH + 10}" width="${totalRowW}" height="32" rx="4" fill="#ef4444" fill-opacity="0.08" stroke="#ef4444" stroke-opacity="0.25" stroke-dasharray="4 4"/>
          <text x="${rowStartX + totalRowW / 2}" y="${rowY[1] + rackH + 30}" text-anchor="middle" fill="#ef4444" font-size="10.5" font-weight="700">HOT AISLE (EXHAUST)</text>
          <!-- Cold Aisle Containment -->
          <rect x="${rowStartX}" y="${coldY}" width="${totalRowW}" height="${coldH}" rx="6" fill="#0284c7" fill-opacity="0.12" stroke="#38bdf8" stroke-opacity="0.45" stroke-dasharray="5 4"/>
          <text x="${rowStartX + totalRowW / 2}" y="${coldY + coldH / 2 + 4}" text-anchor="middle" fill="#0284c7" font-size="11.5" font-weight="700">❄ COLD AISLE CONTAINMENT · 68°F · 100GbE OVERHEAD FIBER TRAY ❄</text>
          <!-- Labeled Racks -->
          ${racksSvg}
          <!-- Footer Label -->
          <text x="${hallX + hallW / 2}" y="${hallY + hallH + 24}" text-anchor="middle" fill="#64748b" font-size="11">RAISED FLOOR PLAN · ${esc(b.hall.toUpperCase())} · ${b.rack_count} CABINETS · CLICK ANY RACK TO INSPECT 42U ELEVATION</text>
        </svg>
      </div>`;

    body.querySelectorAll("[data-open-rack]").forEach(el => {
      el.onclick = () => openRackView(siteId, b.id, el.dataset.openRack);
    });
  }

  function serverComponentSvg(unit) {
    const hasHigh = unit.high_findings > 0;
    const nicCol = hasHigh ? "#ef4444" : (unit.finding_count > 0 ? "#f59e0b" : "#22c55e");
    const svcs = (unit.services || []).slice(0, 6);
    const svcBoxes = svcs.map((s, i) => {
      const col = i % 3, row = Math.floor(i / 3);
      const bx = 22 + col * 150, by = 152 + row * 34;
      const sc = s.findings && s.findings.length ? "#ef4444" : "#38bdf8";
      const shortId = s.id.split(".").slice(-1)[0];
      return `
        <rect x="${bx}" y="${by}" width="140" height="26" rx="4" fill="#0f172a" stroke="${sc}" stroke-width="1.3"/>
        <circle cx="${bx + 10}" cy="${by + 13}" r="3" fill="${sc}"/>
        <text x="${bx + 19}" y="${by + 17}" fill="#e2e8f0" font-size="10" font-weight="600">${esc(shortId.slice(0, 19))}</text>`;
    }).join("");

    return `
      <svg viewBox="0 0 490 232" xmlns="http://www.w3.org/2000/svg" style="background:#0b1120;border-radius:8px;border:1px solid #334155;">
        <text x="16" y="20" fill="#94a3b8" font-size="10.5" font-weight="700">2U CHASSIS HARDWARE &amp; WORKLOAD CUTAWAY · ${esc(unit.host.toUpperCase())}</text>
        <!-- Dual Redundant PSUs -->
        <rect x="16" y="32" width="76" height="44" rx="4" fill="#1e293b" stroke="#22c55e" stroke-width="1.2"/>
        <text x="54" y="51" text-anchor="middle" fill="#86efac" font-size="9.5" font-weight="700">PSU-A</text>
        <text x="54" y="65" text-anchor="middle" fill="#94a3b8" font-size="8.5">800W · OK</text>
        <rect x="16" y="82" width="76" height="44" rx="4" fill="#1e293b" stroke="#22c55e" stroke-width="1.2"/>
        <text x="54" y="101" text-anchor="middle" fill="#86efac" font-size="9.5" font-weight="700">PSU-B</text>
        <text x="54" y="115" text-anchor="middle" fill="#94a3b8" font-size="8.5">800W · HA</text>
        <!-- Dual CPUs & RAM -->
        <rect x="104" y="32" width="132" height="94" rx="5" fill="#111827" stroke="#475569"/>
        <rect x="114" y="42" width="48" height="42" rx="3" fill="#1e293b" stroke="#38bdf8"/>
        <text x="138" y="61" text-anchor="middle" fill="#e0f2fe" font-size="9.5" font-weight="700">CPU 0</text>
        <text x="138" y="74" text-anchor="middle" fill="#94a3b8" font-size="8">32c</text>
        <rect x="176" y="42" width="48" height="42" rx="3" fill="#1e293b" stroke="#38bdf8"/>
        <text x="200" y="61" text-anchor="middle" fill="#e0f2fe" font-size="9.5" font-weight="700">CPU 1</text>
        <text x="200" y="74" text-anchor="middle" fill="#94a3b8" font-size="8">32c</text>
        <rect x="114" y="92" width="110" height="24" rx="3" fill="#0f2942" stroke="#0284c7"/>
        <text x="169" y="108" text-anchor="middle" fill="#bae6fd" font-size="9" font-weight="700">512 GB DDR5 ECC RAM</text>
        <!-- NVMe Storage Bays -->
        <rect x="248" y="32" width="108" height="94" rx="5" fill="#111827" stroke="#475569"/>
        <text x="302" y="47" text-anchor="middle" fill="#94a3b8" font-size="9" font-weight="700">NVMe STORAGE</text>
        ${[0,1,2,3].map(i => `<rect x="${256 + i * 24}" y="54" width="18" height="62" rx="2" fill="#1e293b" stroke="#64748b"/><circle cx="${265 + i * 24}" cy="64" r="2.2" fill="#22c55e"/>`).join("")}
        <!-- Dual 25GbE NICs -->
        <rect x="368" y="32" width="106" height="94" rx="5" fill="#111827" stroke="${nicCol}" stroke-width="1.8"/>
        <text x="421" y="48" text-anchor="middle" fill="${nicCol}" font-size="9.5" font-weight="700">DUAL 25GbE NIC</text>
        <text x="421" y="66" text-anchor="middle" fill="#cbd5e1" font-size="8.5">eth0 → ToR-A</text>
        <text x="421" y="80" text-anchor="middle" fill="#cbd5e1" font-size="8.5">eth1 → ToR-B</text>
        <text x="421" y="102" text-anchor="middle" fill="${nicCol}" font-size="9" font-weight="700">${hasHigh ? "⚠ UNDECLARED EGRESS" : (unit.finding_count ? "⚠ DRIFT DETECTED" : "● FLOWS VERIFIED")}</text>
        <!-- Hosted Workload Layer -->
        <text x="16" y="144" fill="#94a3b8" font-size="9.5" font-weight="700">HOSTED WORKLOAD COMPONENTS (${unit.service_count} SERVICES)</text>
        ${svcBoxes}
      </svg>`;
  }

  async function openRackView(siteId, buildingId, rackId, focusSlot) {
    const resp = await fetch(`/api/globe/site/${encodeURIComponent(siteId)}/building/${encodeURIComponent(buildingId)}/rack/${encodeURIComponent(rackId)}`);
    const json = await resp.json();
    if (!json.ok) return;
    const r = json.rack;
    document.getElementById("drill-overlay").hidden = false;
    setCrumbs([
      { label: "Global 3D Globe", onClick: closeDrillOverlay },
      { label: r.site.name, onClick: () => openBuildingsView(siteId) },
      { label: `${r.building.name} (Rack Grid)`, onClick: () => openDatacenterGridView(siteId, buildingId) },
      { label: `Rack ${r.rack.id} (${r.rack.row} · 42U)`, onClick: null },
    ]);

    const servers = r.units.filter(u => u.role === "server");
    const defaultUnit =
      (focusSlot && servers.find(u => u.u_slot === focusSlot)) ||
      servers.find(u => u.finding_count > 0) ||
      servers[0] ||
      null;

    const body = document.getElementById("drill-body");
    body.innerHTML = `
      <div class="rack-layout">
        <div class="cabinet">
          <div class="cabinet-hdr">
            <span>CABINET ${esc(r.rack.id)} · ${esc(r.rack.row)} · 42U</span>
            <span>${r.total_hosts} hosts · ${r.total_services} svcs</span>
          </div>
          <div class="u-list" id="u-list">
            ${r.units.map(u => {
              const range = u.u_height > 1 ? `U${String(u.u_slot).padStart(2,"0")}-${String(u.u_slot + u.u_height - 1).padStart(2,"0")}` : `U${String(u.u_slot).padStart(2,"0")}`;
              const cls = u.role === "tor_switch" ? "tor" : esc(u.status);
              const isAct = defaultUnit && u.host === defaultUnit.host ? "active" : "";
              const bezel = u.role === "tor_switch"
                ? `<div class="bezel">${'<span class="bay port"></span>'.repeat(8)}</div>`
                : `<div class="bezel">${'<span class="bay"></span>'.repeat(6)}</div>`;
              return `
                <div class="u-unit ${cls} ${isAct}" data-host="${esc(u.host)}">
                  <span class="u-num">${range}</span>
                  <span class="led"></span>
                  ${bezel}
                  <span>
                    <strong>${esc(u.host)}</strong><br>
                    <span class="u-meta">${u.role === "tor_switch" ? esc(u.label) : `${esc(u.tier)} · ${u.service_count} svc(s) · ${(u.business_units || []).join(", ")}`}</span>
                  </span>
                  ${u.finding_count ? `<span class="pill ${u.high_findings?"pill-high":"pill-med"}">${u.finding_count}</span>` : (u.role === "tor_switch" ? `<span class="pill pill-ok">100G</span>` : `<span class="pill pill-ok">OK</span>`)}
                </div>`;
            }).join("")}
          </div>
        </div>
        <div class="chassis-panel" id="chassis-panel"></div>
      </div>`;

    function renderChassis(unit) {
      const cp = document.getElementById("chassis-panel");
      if (!unit) {
        cp.innerHTML = `<div class="card"><h3>Empty Rack</h3><p style="color:var(--muted)">No servers mounted in this cabinet.</p></div>`;
        return;
      }
      const findsHtml = unit.findings && unit.findings.length
        ? unit.findings.map(f => `<li><span><strong>${esc(f.scenario)}</strong><br><span style="color:var(--muted);font-size:11px">${esc(f.source)} → ${esc(f.target)}</span></span><span class="pill ${f.severity==="high"?"pill-high":"pill-med"}">${esc(f.severity)}</span></li>`).join("")
        : `<li><span style="color:var(--muted)">No drift or rogue findings on this server chassis.</span></li>`;

      const svcsHtml = (unit.services || []).map(s => {
        const outPeers = (s.outbound || []).slice(0, 4).map(p =>
          `<button type="button" class="crumb" style="font-size:10.5px;padding:2px 7px;" data-peer-site="${esc(p.peer_site||"")}" data-peer-bldg="${esc(p.peer_building||"")}" data-peer-rack="${esc(p.peer_rack||"")}">→ ${esc(p.peer)} (${p.flow_count})</button>`
        ).join("");
        return `
          <li style="flex-direction:column;align-items:stretch;cursor:default;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${esc(s.id)}</strong>
              <span class="pill ${s.findings && s.findings.length ? "pill-high" : "pill-ok"}">${esc(s.tier)}</span>
            </div>
            <div style="font-size:11px;color:var(--muted)">BU: ${esc(s.business_unit)} · ${s.outbound.length} outbound · ${s.inbound.length} inbound</div>
            ${outPeers ? `<div class="chips" style="margin-top:4px;">${outPeers}</div>` : ""}
          </li>`;
      }).join("");

      cp.innerHTML = `
        <div class="card">
          <h3>Components · ${esc(unit.host)} (U${unit.u_slot}–U${unit.u_slot + unit.u_height - 1})</h3>
          <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">
            ${esc(r.site.name)} › ${esc(r.building.name)} › Rack ${esc(r.rack.id)} (${esc(r.rack.row)})
          </div>
          ${serverComponentSvg(unit)}
        </div>
        <div class="card">
          <h3>Findings on This Chassis</h3>
          <ul class="list" style="max-height:130px;">${findsHtml}</ul>
        </div>
        <div class="card">
          <h3>Hosted Services &amp; Outbound Flows (Click Peer to Jump)</h3>
          <ul class="list" style="max-height:280px;">${svcsHtml}</ul>
        </div>`;

      cp.querySelectorAll("button[data-peer-site]").forEach(btn => {
        btn.onclick = () => {
          const ps = btn.dataset.peerSite, pb = btn.dataset.peerBldg, pr = btn.dataset.peerRack;
          if (ps && pb && pr) {
            drillSite(ps);
            openRackView(ps, pb, pr);
          } else if (ps) {
            closeDrillOverlay();
            drillSite(ps);
          }
        };
      });
    }

    renderChassis(defaultUnit);
    body.querySelectorAll(".u-unit[data-host]").forEach(el => {
      const unit = servers.find(u => u.host === el.dataset.host);
      if (!unit) return;
      el.onclick = () => {
        body.querySelectorAll(".u-unit").forEach(x => x.classList.remove("active"));
        el.classList.add("active");
        renderChassis(unit);
      };
    });
  }

  document.getElementById("btn-back-globe").onclick = closeDrillOverlay;

  async function loadInitial() {
    const resp = await fetch("/api/globe");
    const json = await resp.json();
    if (json.ok) renderGlobeData(json.globe);
  }

  document.getElementById("btn-generate").onclick = async () => {
    const btn = document.getElementById("btn-generate");
    btn.disabled = true;
    btn.textContent = "Generating...";
    try {
      const resp = await fetch("/api/globe/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preset: document.getElementById("sel-preset").value,
          seed: parseInt(document.getElementById("inp-seed").value || "42", 10),
          scenarios: {
            shadow_saas: document.getElementById("sc-shadow").checked,
            exfil_2am: document.getElementById("sc-exfil").checked,
            failover_drift: document.getElementById("sc-failover").checked,
            stale_legacy: document.getElementById("sc-stale").checked,
          },
        }),
      });
      const json = await resp.json();
      if (json.ok) {
        cachedCampus = null;
        renderGlobeData(json.globe);
        if (activeSiteId) drillSite(activeSiteId);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Generate F500 Estate";
    }
  };

  document.getElementById("btn-close-drawer").onclick = () => {
    document.getElementById("site-drawer").hidden = true;
    activeSiteId = null;
  };
  document.getElementById("btn-reset-cam").onclick = () => {
    if (globe) globe.pointOfView({ lat: 30, lng: -20, altitude: 2.2 }, 800);
  };


  async function publishToWebGL(siteId) {
    const statusEl = document.getElementById("gen-status");
    statusEl.textContent = "Signing DSSEv1 Ed25519 envelope for WebGL Explorer...";
    try {
      const resp = await fetch("/api/globe/publish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ site_id: siteId || null }),
      });
      const json = await resp.json();
      if (json.ok && json.explore_url) {
        window.location.href = json.explore_url;
        return;
      }
      statusEl.textContent = "Publish failed: " + (json.error || resp.status);
    } catch (err) {
      statusEl.textContent = "Publish failed: " + err.message;
    }
  }
  document.getElementById("btn-publish-webgl").onclick = () => publishToWebGL(activeSiteId);

  initTheme();
  initGlobe();
  loadInitial();
})();
</script>
</body>
</html>
"""
