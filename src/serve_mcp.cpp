#include "serve_mcp.hpp"
#include "../include/ctq.h"
#include "common.hpp"
#include "engine.hpp"
#include "mcp_manage.hpp"
#include "net_h2.hpp"
#include "parquet.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  using srv_sock_t = SOCKET;
  static constexpr srv_sock_t kSrvBadSock = INVALID_SOCKET;
  static void srv_close(srv_sock_t s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <sys/socket.h>
  #include <unistd.h>
  using srv_sock_t = int;
  static constexpr srv_sock_t kSrvBadSock = -1;
  static void srv_close(srv_sock_t s) { if (s >= 0) close(s); }
#endif

namespace ctq {

namespace {

std::string take_json(char* p) {
    if (!p) return "{}";
    std::string s(p);
    ctq_free(p);
    return s;
}

bool parse_strict_content_length(std::string_view sv, size_t max_allowed, size_t& out) {
    std::string s = trim_sv(sv);
    if (s.empty() || s.size() > 10) return false;
    uint64_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        val = val * 10 + static_cast<uint64_t>(c - '0');
        if (val > max_allowed) return false;
    }
    out = static_cast<size_t>(val);
    return true;
}

bool is_local_origin_safe(std::string_view origin_hdr) {
    if (origin_hdr.empty()) return true;
    std::string o = to_lower_ascii(trim_sv(origin_hdr));
    return o.rfind("http://127.0.0.1:", 0) == 0 ||
           o == "http://127.0.0.1" ||
           o.rfind("http://localhost:", 0) == 0 ||
           o == "http://localhost" ||
           o.rfind("http://[::1]:", 0) == 0 ||
           o == "http://[::1]";
}

std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') out.push_back(' ');
        else if (s[i] == '%' && i + 2 < s.size()) {
            int a = hv(s[i + 1]), b = hv(s[i + 2]);
            if (a >= 0 && b >= 0) {
                out.push_back(static_cast<char>((a << 4) | b));
                i += 2;
            } else out.push_back(s[i]);
        } else out.push_back(s[i]);
    }
    return out;
}

std::map<std::string, std::string> parse_query_params(std::string_view qs) {
    std::map<std::string, std::string> m;
    size_t pos = 0;
    while (pos < qs.size()) {
        size_t amp = qs.find('&', pos);
        std::string_view pair = (amp == std::string_view::npos) ? qs.substr(pos) : qs.substr(pos, amp - pos);
        size_t eq = pair.find('=');
        if (eq != std::string_view::npos) {
            m[url_decode(pair.substr(0, eq))] = url_decode(pair.substr(eq + 1));
        } else if (!pair.empty()) {
            m[url_decode(pair)] = "1";
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return m;
}

/* Plain dark-only 100% sans-serif Embedded Web UI for CTQuery (`ctq serve`) */
const char* kEmbeddedWebUI = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CTQuery v)HTML" CTQ_VERSION_STR R"HTML(</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif !important}
body{margin:0;padding:16px;background:#111111;color:#e5e5e5;font-size:14px;line-height:1.45}
.wrap{max-width:1140px;margin:0 auto}
header{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:12px;border-bottom:1px solid #333333;padding-bottom:8px;margin-bottom:14px}
.brand{background:none;border:none;padding:0;font-size:17px;font-weight:600;color:#f0f0f0;cursor:pointer}
.brand small{font-weight:400;font-size:12px;color:#999999;margin-left:4px}
nav{display:flex;flex-wrap:wrap;gap:14px}
.nav-tab{background:none;border:none;padding:2px 0;font-size:13px;color:#6cb6ff;cursor:pointer}
.nav-tab.active{color:#ffffff;font-weight:600;text-decoration:underline}
.hidden{display:none !important}
.muted{color:#999999}
.ok{color:#56d364}
.err{color:#f85149}
a{color:#6cb6ff;text-decoration:none}
a:hover{text-decoration:underline}
input,select,button{font-size:13px;padding:5px 8px;border:1px solid #3a3a3a;background:#1a1a1a;color:#e5e5e5}
button{cursor:pointer;background:#222222}
button:hover{background:#2c2c2c}
button:disabled{opacity:0.55;cursor:default}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.between{justify-content:space-between}
.grow{flex:1;min-width:220px}
.box{border:1px solid #2e2e2e;padding:12px;margin-bottom:12px;background:#161616}
.err-box{border:1px solid #7f1d1d;background:#221111;color:#fca5a5;padding:8px 10px;margin-bottom:12px;font-size:13px}
.filters{margin-top:10px;padding-top:10px;border-top:1px solid #2e2e2e}
.grid{display:grid;gap:8px}
.g6{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}
.g4{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.g3{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.g2{grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
label.fld{display:block;font-size:12px;color:#aaaaaa}
label.fld input,label.fld select{width:100%;margin-top:3px}
.meta-bar{font-size:12px;color:#aaaaaa;margin-bottom:8px}
.table-wrap{overflow-x:auto;margin-bottom:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border:1px solid #2e2e2e;vertical-align:top}
th{background:#1c1c1c;font-weight:600;font-size:12px;color:#cccccc}
tbody tr.clickable:hover{background:#1f1f1f;cursor:pointer}
.right{text-align:right}
.nowrap{white-space:nowrap}
.break{word-break:break-all}
.kv{display:grid;grid-template-columns:130px 1fr;gap:4px 8px;font-size:13px;margin:0}
.kv dt{color:#999999;margin:0}
.kv dd{margin:0;word-break:break-all}
pre{background:#121212;border:1px solid #2e2e2e;color:#d8d8d8;padding:8px;overflow-x:auto;max-height:300px;font-size:12px;margin:4px 0 0;white-space:pre-wrap;word-break:break-all}
.san-box{display:flex;flex-wrap:wrap;gap:4px;max-height:220px;overflow-y:auto;margin-top:8px}
.san-chip{padding:2px 6px;font-size:12px}
.stat-num{font-size:18px;font-weight:600;margin-top:2px;color:#f0f0f0}
h2{margin:0 0 8px;font-size:15px;font-weight:600;color:#f0f0f0}
h3{margin:12px 0 6px;font-size:13px;font-weight:600;color:#cccccc}
p{margin:6px 0}
#toastBox{position:fixed;bottom:14px;right:14px;border:1px solid #444444;background:#1a1a1a;color:#e5e5e5;padding:6px 10px;font-size:12px;z-index:50}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <button id="brandBtn" type="button" class="brand">CTQuery<small>v)HTML" CTQ_VERSION_STR R"HTML(</small></button>
    <nav aria-label="Navigation">
      <button type="button" data-nav="search" class="nav-tab active">Search</button>
      <button type="button" data-nav="subs" class="nav-tab">Subdomains</button>
      <button type="button" data-nav="registry" class="nav-tab">Logs &amp; CAs</button>
      <button type="button" data-nav="settings" class="nav-tab">Settings</button>
    </nav>
  </header>

  <main>
    <div id="errBanner" class="err-box hidden row between">
      <div id="errText" class="break"></div>
      <button id="closeErrBtn" type="button">Close</button>
    </div>

    <section id="viewSearch">
      <div class="box">
        <form id="searchForm" class="row">
          <input id="qInput" type="text" value="" autocomplete="off" spellcheck="false" aria-label="Query" class="grow">
          <button id="submitBtn" type="submit">Search</button>
          <button id="toggleFltBtn" type="button">Filters (<span id="fltCount">1</span>)</button>
        </form>

        <div id="fltDrawer" class="filters hidden">
          <div class="grid g6">
            <label class="fld">Validity
              <select id="fltValidity">
                <option value="all">All</option>
                <option value="valid">Valid</option>
                <option value="expired">Expired</option>
              </select>
            </label>
            <label class="fld">Type
              <select id="fltType">
                <option value="all">All</option>
                <option value="final">Final</option>
                <option value="precert">Precert</option>
              </select>
            </label>
            <label class="fld">Role
              <select id="fltRole">
                <option value="all">All</option>
                <option value="leaf">Leaf</option>
                <option value="ca">CA</option>
              </select>
            </label>
            <label class="fld">Validation
              <select id="fltLevel">
                <option value="">All</option>
                <option value="DV">DV</option>
                <option value="OV">OV</option>
                <option value="EV">EV</option>
              </select>
            </label>
            <label class="fld">Key Algorithm
              <select id="fltAlg">
                <option value="">All</option>
                <option value="ECDSA">ECDSA</option>
                <option value="RSA">RSA</option>
                <option value="Ed25519">Ed25519</option>
              </select>
            </label>
            <label class="fld">Limit
              <select id="fltLimit">
                <option value="50">50</option>
                <option value="100" selected>100</option>
                <option value="250">250</option>
                <option value="500">500</option>
              </select>
            </label>
          </div>
          <div class="grid g4" style="margin-top:8px">
            <label class="fld">Issuer<input id="fltIssuer" type="text"></label>
            <label class="fld">Country<input id="fltCountry" type="text" maxlength="4"></label>
            <label class="fld">Grep<input id="fltGrep" type="text"></label>
            <label class="fld">SPKI Prefix<input id="fltSpki" type="text"></label>
          </div>
          <div class="grid g3" style="margin-top:8px">
            <label class="fld">AKI Prefix<input id="fltAki" type="text"></label>
            <label class="fld">Since<input id="fltSince" type="date"></label>
            <label class="fld">Until<input id="fltUntil" type="date"></label>
          </div>
          <div class="row between" style="margin-top:8px;font-size:13px">
            <div class="row" style="gap:14px">
              <label><input id="fltDedup" type="checkbox" checked> Deduplicate</label>
              <label><input id="fltExact" type="checkbox"> Exact domain only</label>
            </div>
            <button id="resetFltBtn" type="button">Reset</button>
          </div>
        </div>
      </div>

      <div id="metaBar" class="meta-bar row between hidden">
        <div id="metaSummary"></div>
        <div class="row">
          <button id="expJsonBtn" type="button">Export JSON</button>
          <button id="expCsvBtn" type="button">Export CSV</button>
        </div>
      </div>

      <div id="liveTlsBox" class="box hidden"></div>
      <div id="loadingBox" class="box hidden"><span class="muted">Querying...</span></div>

      <div id="overviewCards" class="grid g4">
        <div class="box"><div class="muted" style="font-size:12px">Certificates</div><div class="stat-num">7,699,567,690</div></div>
        <div class="box"><div class="muted" style="font-size:12px">Domain Rows</div><div class="stat-num">36,951,171,867</div></div>
        <div class="box"><div class="muted" style="font-size:12px">Parquet Shards</div><div class="stat-num">306</div></div>
        <div class="box"><div class="muted" style="font-size:12px">Cutover</div><div class="stat-num">2026-12-12</div></div>
      </div>

      <div id="resultsWrap" class="table-wrap hidden">
        <table>
          <thead id="resThead"></thead>
          <tbody id="resTbody"></tbody>
        </table>
      </div>
    </section>

    <section id="viewCert" class="hidden">
      <div class="row between" style="margin-bottom:10px">
        <button id="backSearchBtn" type="button">Back</button>
        <div id="certActions" class="row"></div>
      </div>
      <div id="certLoading" class="box hidden">Loading...</div>
      <div id="certBody"></div>
    </section>

    <section id="viewCertFull" class="hidden">
      <div class="row between" style="margin-bottom:10px">
        <button id="backCertBtn" type="button">Back</button>
        <div id="certFullActions" class="row"></div>
      </div>
      <div id="certFullBody"></div>
    </section>

    <section id="viewRegistry" class="hidden">
      <div class="box">
        <div class="row between" style="margin-bottom:8px">
          <h2>Logs &amp; Intermediate CAs</h2>
          <label class="row" style="font-size:12px;color:#aaaaaa">Filter <input id="regFilter" type="text" style="width:200px"></label>
        </div>
        <h3>Intermediate CAs</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Alias</th><th>Name</th><th>Issuer SHA-256</th><th class="right">Action</th></tr></thead>
            <tbody id="caTbody"></tbody>
          </table>
        </div>
        <h3>CT Logs</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Operator</th><th>Name</th><th>Protocol</th><th class="right">Tree Size</th><th>URL</th></tr></thead>
            <tbody id="logTbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="viewSettings" class="hidden">
      <div class="box">
        <h2>CTQuery v)HTML" CTQ_VERSION_STR R"HTML(</h2>
        <p>Dataset: <a href="https://huggingface.co/datasets/miniopendata/tls-ct" target="_blank" rel="noopener noreferrer">miniopendata/tls-ct</a></p>
        <dl id="sysPaths" class="kv" style="margin-top:8px"></dl>
        <h3>Hugging Face Token</h3>
        <p class="muted" style="font-size:12px">Status: <span id="tokBadge">not set</span></p>
        <div class="row">
          <input id="tokInput" type="password" autocomplete="off" aria-label="Hugging Face Token" class="grow">
          <button id="saveTokBtn" type="button">Save</button>
          <button id="clearTokBtn" type="button">Clear</button>
        </div>
      </div>

      <div class="box">
        <div class="row between" style="margin-bottom:8px">
          <h2>Local Cache</h2>
          <div class="row">
            <button id="refreshSetBtn" type="button">Refresh</button>
            <button id="clearCacheBtn" type="button">Clear Cache</button>
          </div>
        </div>
        <div id="cacheCards" class="grid g3"></div>
      </div>

      <div class="box">
        <div class="row between" style="margin-bottom:8px">
          <h2>MCP Agent Manager</h2>
          <div class="row">
            <button id="installDetMcpBtn" type="button">Install Detected</button>
            <button id="installAllMcpBtn" type="button">Install All</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Agent</th><th>ID</th><th>Detected</th><th>Status</th><th>Config Path</th><th class="right">Action</th></tr></thead>
            <tbody id="mcpTbody"></tbody>
          </table>
        </div>
      </div>
    </section>
  </main>
</div>
<div id="toastBox" class="hidden"></div>
<script>
(function(){
  "use strict";
  const st = { mode: "search", view: "search", exportData: null, exportKind: "", detail: null, origin: null, reg: null };

  function esc(s){ return String(s === null || s === undefined ? "" : s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
  function fmtDate(u){ return u > 0 ? new Date(u * 1000).toISOString().slice(0, 10) : "-"; }
  function fmtFull(u){ return u > 0 ? new Date(u * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC") : "-"; }
  function fmtBytes(b){
    if (!b || b <= 0) return "0 B";
    if (b < 1024) return b + " B";
    if (b < 1048576) return (b / 1024).toFixed(1) + " KiB";
    if (b < 1073741824) return (b / 1048576).toFixed(2) + " MiB";
    return (b / 1073741824).toFixed(2) + " GiB";
  }
  function toast(m){
    const el = document.getElementById("toastBox");
    el.textContent = m; el.classList.remove("hidden");
    clearTimeout(toast._t); toast._t = setTimeout(() => el.classList.add("hidden"), 2400);
  }
  function showErr(m){ document.getElementById("errText").textContent = m; document.getElementById("errBanner").classList.remove("hidden"); }
  function hideErr(){ document.getElementById("errBanner").classList.add("hidden"); }

  function copySafe(txt, lbl){
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(() => toast("Copied " + lbl)).catch(() => fbCopy(txt, lbl));
        return;
      }
    } catch (e) {}
    fbCopy(txt, lbl);
  }
  function fbCopy(txt, lbl){
    try {
      const ta = document.createElement("textarea");
      ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select(); document.execCommand("copy"); document.body.removeChild(ta);
      toast("Copied " + lbl);
    } catch (e) {}
  }
  function dlBlob(content, name, mime){
    const u = URL.createObjectURL(new Blob([content], { type: mime || "text/plain;charset=utf-8" }));
    const a = document.createElement("a"); a.href = u; a.download = name;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(u), 1000);
  }

  function showView(v){
    st.view = v;
    ["viewSearch", "viewCert", "viewCertFull", "viewRegistry", "viewSettings"].forEach(id => document.getElementById(id).classList.add("hidden"));
    if (v === "search") document.getElementById("viewSearch").classList.remove("hidden");
    else if (v === "cert") document.getElementById("viewCert").classList.remove("hidden");
    else if (v === "cert_full") document.getElementById("viewCertFull").classList.remove("hidden");
    else if (v === "registry") { document.getElementById("viewRegistry").classList.remove("hidden"); loadRegistry(); }
    else if (v === "settings") { document.getElementById("viewSettings").classList.remove("hidden"); loadSettings(); }
    window.scrollTo(0, 0);
  }
  function syncNav(){
    document.querySelectorAll(".nav-tab").forEach(b => b.classList.toggle("active", b.getAttribute("data-nav") === st.mode));
  }

  function readFilters(){
    return {
      validity: document.getElementById("fltValidity").value,
      type: document.getElementById("fltType").value,
      role: document.getElementById("fltRole").value,
      level: document.getElementById("fltLevel").value,
      alg: document.getElementById("fltAlg").value,
      limit: document.getElementById("fltLimit").value,
      issuer: document.getElementById("fltIssuer").value.trim(),
      country: document.getElementById("fltCountry").value.trim(),
      grep: document.getElementById("fltGrep").value.trim(),
      spki: document.getElementById("fltSpki").value.trim(),
      aki: document.getElementById("fltAki").value.trim(),
      since: document.getElementById("fltSince").value.trim(),
      until: document.getElementById("fltUntil").value.trim(),
      dedup: document.getElementById("fltDedup").checked,
      exact: document.getElementById("fltExact").checked
    };
  }
  function updateFltBadge(){
    const f = readFilters();
    let c = 0;
    if (f.validity !== "all") c++;
    if (f.type !== "all") c++;
    if (f.role !== "all") c++;
    if (f.level) c++;
    if (f.alg) c++;
    if (f.issuer) c++;
    if (f.country) c++;
    if (f.grep) c++;
    if (f.spki) c++;
    if (f.aki) c++;
    if (f.since) c++;
    if (f.until) c++;
    if (f.dedup) c++;
    if (f.exact) c++;
    document.getElementById("fltCount").textContent = String(c);
  }

  function buildFilterParams(f){
    const p = new URLSearchParams();
    p.set("limit", f.limit);
    p.set("dedup", f.dedup ? "1" : "0");
    if (f.exact) p.set("exact", "1");
    if (f.validity === "valid") p.set("valid", "1");
    if (f.validity === "expired") p.set("expired", "1");
    if (f.type === "final") p.set("final", "1");
    if (f.type === "precert") p.set("precert", "1");
    if (f.role === "ca") p.set("ca", "1");
    if (f.role === "leaf") p.set("leaf", "1");
    if (f.level) p.set("val", f.level);
    if (f.alg) p.set("alg", f.alg);
    if (f.issuer) p.set("issuer", f.issuer);
    if (f.country) p.set("country", f.country);
    if (f.grep) p.set("grep", f.grep);
    if (f.spki) p.set("spki", f.spki);
    if (f.aki) p.set("aki", f.aki);
    if (f.since) p.set("since", f.since);
    if (f.until) p.set("until", f.until);
    return p;
  }

  function fmtMetaSummary(count, kind, m){
    if (!m) return count + " results";
    const parts = [count + " results"];
    if (kind) parts.push(kind);
    if (m.protocol) parts.push(m.protocol);
    if (m.target_path) parts.push(m.target_path);
    if (m.total_row_groups > 0) parts.push("RGs " + m.scanned_row_groups + "/" + m.total_row_groups + " (" + (m.pruned_row_groups || 0) + " pruned)");
    if (m.range_requests !== undefined) parts.push(m.range_requests + " reqs (" + fmtBytes(m.range_bytes || 0) + ")");
    if (m.elapsed_ms !== undefined) parts.push(Math.round(m.elapsed_ms) + " ms");
    return parts.join(" | ");
  }

  async function runQuery(){
    const q = document.getElementById("qInput").value.trim();
    if (!q) { document.getElementById("qInput").focus(); return; }
    hideErr();
    showView("search");
    document.getElementById("liveTlsBox").classList.add("hidden");
    document.getElementById("loadingBox").classList.remove("hidden");
    const f = readFilters();
    const p = buildFilterParams(f);
    try {
      if (st.mode === "subs") {
        p.set("domain", q);
        const d = await fetch("/api/v1/subs?" + p.toString()).then(r => r.json());
        document.getElementById("loadingBox").classList.add("hidden");
        if (!d.ok) { showErr(d.error || "Query failed"); return; }
        st.exportData = d.subdomains || [];
        st.exportKind = "subdomains";
        document.getElementById("metaSummary").textContent = fmtMetaSummary(st.exportData.length, "Subdomains", d.meta);
        document.getElementById("metaBar").classList.remove("hidden");
        document.getElementById("resThead").innerHTML = "<tr><th>#</th><th>Subdomain</th><th class='right'>Rows</th><th class='right'>Distinct Certs</th><th>First Seen</th><th>Latest Expiry</th></tr>";
        const now = Math.floor(Date.now() / 1000);
        const tb = document.getElementById("resTbody");
        if (!st.exportData.length) {
          tb.innerHTML = "<tr><td colspan='6' class='muted'>No matching records</td></tr>";
        } else {
          tb.innerHTML = st.exportData.map((s, i) => `
            <tr class="clickable sub-row" data-sub="${esc(s.sub)}">
              <td class="muted">${i + 1}</td>
              <td>${esc(s.sub)}</td>
              <td class="right">${s.cert_rows || 0}</td>
              <td class="right">${s.distinct_certs || s.cert_rows || 0}</td>
              <td>${s.first_seen_ms > 0 ? fmtDate(Math.floor(s.first_seen_ms / 1000)) : "-"}</td>
              <td class="${(s.max_not_after_unix || 0) >= now ? "ok" : "muted"}">${fmtDate(s.max_not_after_unix)}</td>
            </tr>`).join("");
          tb.querySelectorAll(".sub-row").forEach(tr => tr.addEventListener("click", () => {
            document.getElementById("qInput").value = tr.getAttribute("data-sub");
            document.getElementById("fltExact").checked = true;
            updateFltBadge();
            st.mode = "search"; syncNav(); runQuery();
          }));
        }
        document.getElementById("overviewCards").classList.add("hidden");
        document.getElementById("resultsWrap").classList.remove("hidden");
      } else {
        st.mode = "search"; syncNav();
        p.set("q", q);
        const d = await fetch("/api/v1/search?" + p.toString()).then(r => r.json());
        document.getElementById("loadingBox").classList.add("hidden");
        if (!d.ok) { showErr(d.error || "Search failed"); return; }
        st.exportData = d.results || [];
        st.exportKind = "certificates";
        document.getElementById("metaSummary").textContent = fmtMetaSummary(st.exportData.length, d.detected_type, d.meta);
        document.getElementById("metaBar").classList.remove("hidden");

        if (d.live_tls) {
          const lt = d.live_tls;
          const lb = document.getElementById("liveTlsBox");
          lb.innerHTML = `<strong>Live TLS Handshake:</strong> ${esc(lt.host)}:${lt.port} | ${esc(lt.tls_version)} | ${esc(lt.ciphersuite)} | ALPN: ${esc(lt.alpn || "-")} | Verification: <span class="${lt.verify_ok ? "ok" : "err"}">${lt.verify_ok ? "OK" : "FAILED"}</span>`;
          lb.classList.remove("hidden");
        }

        document.getElementById("resThead").innerHTML = "<tr><th>Logged</th><th>Type</th><th>Identity</th><th>Issuer</th><th>Key</th><th>Expires</th><th>SHA-256</th></tr>";
        const now = Math.floor(Date.now() / 1000);
        const tb = document.getElementById("resTbody");
        if (!st.exportData.length) {
          tb.innerHTML = "<tr><td colspan='7' class='muted'>No matching records</td></tr>";
        } else {
          tb.innerHTML = st.exportData.map((c, i) => {
            const lg = c.first_ct_timestamp_ms > 0 ? new Date(c.first_ct_timestamp_ms).toISOString().slice(0, 16).replace("T", " ") : "-";
            const typ = (c.ct_poison ? "Precert" : "Final") + (c.is_ca ? " CA" : "") + (c.validation_level ? " " + c.validation_level : "");
            const idn = c.domain || c.subject_cn || c.matched_via || "(no DNS SAN)";
            const iss = c.issuer_known_ca || c.issuer_cn || c.issuer_org || "-";
            const key = c.pubkey_alg ? (c.pubkey_alg + (c.pubkey_bits ? " (" + c.pubkey_bits + ")" : "")) : "-";
            const expCls = c.not_after_unix > 0 ? (c.not_after_unix >= now ? "ok" : "err") : "muted";
            return `
              <tr class="clickable cert-row" data-idx="${i}">
                <td class="nowrap">${esc(lg)}</td>
                <td class="nowrap">${esc(typ)}</td>
                <td class="break">${esc(idn)}</td>
                <td>${esc(iss)}</td>
                <td class="nowrap">${esc(key)}</td>
                <td class="nowrap ${expCls}">${fmtDate(c.not_after_unix)}</td>
                <td class="nowrap">${esc((c.cert_sha256 || "").slice(0, 16))}</td>
              </tr>`;
          }).join("");
          tb.querySelectorAll(".cert-row").forEach(tr => tr.addEventListener("click", () => {
            const c = st.exportData[parseInt(tr.getAttribute("data-idx"), 10)];
            openCert(c.domain || "", c.cert_sha256 || "");
          }));
        }
        document.getElementById("overviewCards").classList.add("hidden");
        document.getElementById("resultsWrap").classList.remove("hidden");
      }
    } catch (err) {
      document.getElementById("loadingBox").classList.add("hidden");
      showErr(err.message);
    }
  }

  async function openCert(dom, sha){
    hideErr();
    st.origin = null;
    showView("cert");
    document.getElementById("certBody").innerHTML = "";
    document.getElementById("certActions").innerHTML = "";
    document.getElementById("certLoading").classList.remove("hidden");
    try {
      const d = await fetch("/api/v1/inspect?domain=" + encodeURIComponent(dom || "") + "&sha256=" + encodeURIComponent(sha || "")).then(r => r.json());
      document.getElementById("certLoading").classList.add("hidden");
      if (!d.ok) { showErr(d.error || "Inspect failed"); return; }
      st.detail = d.detail;
      renderCert();
    } catch (err) {
      document.getElementById("certLoading").classList.add("hidden");
      showErr(err.message);
    }
  }

  function renderCert(){
    const det = st.detail;
    if (!det) return;
    const c = det.cert, orig = st.origin;
    const pair = det.paired_final_sha256 || det.paired_precert_sha256 || "";
    const pairLbl = det.paired_final_sha256 ? "Paired Final" : "Paired Precert";

    document.getElementById("certActions").innerHTML =
      (pair ? `<button id="pairBtn" type="button">${pairLbl}</button>` : "") +
      `<button id="origBtn" type="button">${orig ? "Refetch Origin" : "Fetch Origin PEM"}</button>` +
      `<button id="fullBtn" type="button">All Fields</button>` +
      `<a href="https://crt.sh/?q=${encodeURIComponent(c.cert_sha256)}" target="_blank" rel="noopener noreferrer">crt.sh</a>`;

    const now = Math.floor(Date.now() / 1000);
    const expired = c.not_after_unix > 0 && now > c.not_after_unix;
    const days = c.not_after_unix > 0 ? Math.round(Math.abs(c.not_after_unix - now) / 86400) : 0;
    const vTxt = c.not_after_unix > 0 ? (expired ? `Expired (${days}d ago)` : `Valid (${days}d left)`) : "-";

    let origHtml = "";
    if (orig) {
      const fullPem = [orig.cert_pem, ...(orig.chain_pem || [])].join("\n");
      origHtml = `
        <div class="box">
          <div class="row between" style="margin-bottom:6px">
            <div>
              <strong>Origin Certificate</strong>
              <span class="${orig.sha256_verified ? "ok" : "err"}" style="margin-left:8px">${orig.sha256_verified ? "SHA-256 VERIFIED" : "SHA-256 MISMATCH"}</span>
              <span class="muted" style="margin-left:8px">${esc(orig.log_operator)} / ${esc(orig.log_name)} #${orig.leaf_index} (${orig.der_size_bytes} B · ${Math.round(orig.elapsed_ms)} ms)</span>
            </div>
            <div class="row">
              <button id="cpPemBtn" type="button">Copy PEM</button>
              <button id="dlPemBtn" type="button">Download PEM</button>
            </div>
          </div>
          <div class="grid g2">
            <div><div class="muted" style="font-size:12px">Decoded X.509</div><pre>${esc(orig.openssl_text || "")}</pre></div>
            <div><div class="muted" style="font-size:12px">PEM Chain (${1 + (orig.chain_pem ? orig.chain_pem.length : 0)})</div><pre>${esc(fullPem)}</pre></div>
          </div>
        </div>`;
    }

    const ku = (c.key_usage_names && c.key_usage_names.length) ? c.key_usage_names.join(", ") : "-";
    const sans = det.all_domains || [];
    const sanChips = sans.map(d => `<button type="button" class="san-chip" data-dom="${esc(d)}">${esc(d)}</button>`).join("");
    const sights = (c.ct_sightings || []).map((s, idx) => `
      <tr>
        <td>${s.log_id}</td>
        <td>${esc(s.log_operator)}</td>
        <td>${esc(s.log_name)}</td>
        <td>${s.entry_type === 1 ? "Precert" : "Final"}</td>
        <td class="right">${Number(s.leaf_index || 0).toLocaleString()}</td>
        <td>${esc(s.timestamp_iso || "-")}</td>
        <td class="right"><button type="button" class="sight-btn" data-idx="${idx}">Fetch</button></td>
      </tr>`).join("") || "<tr><td colspan='7' class='muted'>None</td></tr>";

    document.getElementById("certBody").innerHTML = `
      ${origHtml}
      <div class="box">
        <div class="row between" style="margin-bottom:6px">
          <h2 class="break">${esc(c.subject_cn || det.primary_domain || c.domain || c.cert_sha256.slice(0, 16))}</h2>
          <span class="${expired ? "err" : "ok"}">${c.ct_poison ? "Precert" : "Final"}${c.is_ca ? " | CA" : ""} | ${esc(c.validation_level || (c.is_ca ? "CA" : "DV"))} | ${vTxt}</span>
        </div>
        <div class="row" style="margin-bottom:10px">
          <span class="break">SHA-256: ${esc(c.cert_sha256)}</span>
          <button id="cpShaBtn" type="button">Copy</button>
        </div>
        <div style="margin-bottom:10px">Not Before: ${fmtFull(c.not_before_unix)} &nbsp;|&nbsp; Not After: ${fmtFull(c.not_after_unix)}</div>
        <div class="grid g2">
          <div>
            <h3>Subject</h3>
            <dl class="kv">
              <dt>CN</dt><dd>${esc(c.subject_cn || "-")}</dd>
              <dt>Organization</dt><dd>${esc(c.subject_org || "-")}</dd>
              <dt>OU</dt><dd>${esc(c.subject_ou || "-")}</dd>
              <dt>Location</dt><dd>${esc([c.subject_country, c.subject_state, c.subject_locality].filter(Boolean).join(" / ") || "-")}</dd>
              <dt>Category</dt><dd>${esc(c.business_category || "-")}</dd>
              <dt>Serial / Juris.</dt><dd>${esc([c.subject_serial_number, c.jurisdiction_info].filter(Boolean).join(" | ") || "-")}</dd>
            </dl>
          </div>
          <div>
            <h3>Issuer</h3>
            <dl class="kv">
              <dt>Known CA</dt><dd>${esc(c.issuer_known_ca || "-")}</dd>
              <dt>CN</dt><dd>${esc(c.issuer_cn || "-")}</dd>
              <dt>Organization</dt><dd>${esc(c.issuer_org || "-")}</dd>
              <dt>Country</dt><dd>${esc(c.issuer_country || "-")}</dd>
              <dt>Cert Serial</dt><dd>${esc(c.cert_serial || "-")}</dd>
              <dt>Issuer SHA-256</dt><dd>${esc(c.issuer_sha256 || "-")}</dd>
            </dl>
          </div>
        </div>
        <h3>Key &amp; Extensions</h3>
        <div class="grid g2">
          <dl class="kv">
            <dt>Signature</dt><dd>${esc(c.sig_alg || "-")}</dd>
            <dt>Public Key</dt><dd>${esc(c.pubkey_alg || "-")} ${c.pubkey_bits || ""}</dd>
            <dt>SKI</dt><dd>${esc(c.ski || "-")}</dd>
            <dt>AKI</dt><dd>${esc(c.aki || "-")}</dd>
            <dt>SPKI SHA-256</dt><dd>${esc(c.spki_sha256 || "-")}</dd>
          </dl>
          <dl class="kv">
            <dt>Key Usage</dt><dd>${esc(ku)}</dd>
            <dt>Ext Key Usage</dt><dd>${esc(c.ext_key_usage || "-")}</dd>
            <dt>CA / Must-Staple</dt><dd>${c.is_ca ? "Yes" : "No"}${c.path_len_constraint !== undefined && c.path_len_constraint !== null ? " (pathLen=" + c.path_len_constraint + ")" : ""} / ${c.must_staple ? "Yes" : "No"}</dd>
            <dt>Policy OIDs</dt><dd>${esc(c.policy_oids || "-")}</dd>
            <dt>AIA / OCSP / CRL</dt><dd>${esc([c.aia_ca_issuers, c.aia_ocsp_urls, c.crl_dp_urls].filter(Boolean).join(" | ") || "-")}</dd>
          </dl>
        </div>
      </div>

      <div class="box">
        <div class="row between">
          <h3>Identities &amp; SANs (${sans.length} DNS${c.san_other_names ? " | " + esc(c.san_other_names) : ""})</h3>
          <label class="row" style="font-size:12px;color:#aaaaaa">Filter <input id="sanFilter" type="text" style="width:180px"></label>
        </div>
        <div class="san-box">${sanChips || "<span class='muted'>No DNS SANs</span>"}</div>
      </div>

      <div class="box">
        <h3>CT Log Sightings (${(c.ct_sightings || []).length})</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Operator</th><th>Log</th><th>Type</th><th class="right">Index</th><th>Timestamp</th><th class="right">Origin</th></tr></thead>
            <tbody>${sights}</tbody>
          </table>
        </div>
      </div>`;

    document.getElementById("cpShaBtn").addEventListener("click", () => copySafe(c.cert_sha256, "SHA-256"));
    document.getElementById("origBtn").addEventListener("click", () => fetchOrigin(-1));
    document.getElementById("fullBtn").addEventListener("click", renderCertFull);
    const pb = document.getElementById("pairBtn");
    if (pb) pb.addEventListener("click", () => openCert(det.paired_domain || det.primary_domain || "", pair));
    if (orig) {
      const fullPem = [orig.cert_pem, ...(orig.chain_pem || [])].join("\n");
      document.getElementById("cpPemBtn").addEventListener("click", () => copySafe(fullPem, "PEM"));
      document.getElementById("dlPemBtn").addEventListener("click", () => dlBlob(fullPem, (c.cert_sha256 || "cert").slice(0, 16) + ".pem", "application/x-pem-file"));
    }
    document.getElementById("sanFilter").addEventListener("input", e => {
      const kw = e.target.value.trim().toLowerCase();
      document.querySelectorAll(".san-chip").forEach(b => b.classList.toggle("hidden", Boolean(kw && !b.getAttribute("data-dom").toLowerCase().includes(kw))));
    });
    document.querySelectorAll(".san-chip").forEach(b => b.addEventListener("click", () => {
      document.getElementById("qInput").value = b.getAttribute("data-dom").replace(/^\*\./, "");
      st.mode = "search"; syncNav(); runQuery();
    }));
    document.querySelectorAll(".sight-btn").forEach(b => b.addEventListener("click", () => fetchOrigin(parseInt(b.getAttribute("data-idx"), 10))));
  }

  async function fetchOrigin(idx){
    if (!st.detail) return;
    hideErr();
    const btn = document.getElementById("origBtn");
    if (btn) { btn.disabled = true; btn.textContent = "Fetching..."; }
    try {
      const u = "/api/v1/origin?domain=" + encodeURIComponent(st.detail.primary_domain || "") +
                "&sha256=" + encodeURIComponent(st.detail.cert.cert_sha256 || "") +
                "&idx=" + idx;
      const d = await fetch(u).then(r => r.json());
      if (!d.ok) throw new Error(d.error || "Origin fetch failed");
      st.origin = d.origin;
      toast("Origin certificate verified");
      renderCert();
    } catch (err) {
      showErr(err.message);
      if (btn) { btn.disabled = false; btn.textContent = "Fetch Origin PEM"; }
    }
  }

  function renderCertFull(){
    if (!st.detail) return;
    showView("cert_full");
    const c = st.detail.cert;
    document.getElementById("certFullActions").innerHTML = `<button id="dlCertJsonBtn" type="button">Download JSON</button>`;
    const rows = Object.entries(c).map(([k, v], i) => `
      <tr>
        <td class="muted">${i + 1}</td>
        <td class="nowrap">${esc(k)}</td>
        <td class="break">${esc(typeof v === "object" && v !== null ? JSON.stringify(v) : String(v ?? "-"))}</td>
      </tr>`).join("");
    document.getElementById("certFullBody").innerHTML = `
      <div class="box">
        <h2 class="break">All Fields | ${esc(c.cert_sha256)}</h2>
        <div class="table-wrap">
          <table><thead><tr><th>#</th><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
        </div>
      </div>`;
    document.getElementById("dlCertJsonBtn").addEventListener("click", () => {
      dlBlob(JSON.stringify({ detail: st.detail, origin: st.origin }, null, 2), "cert-" + (c.cert_sha256 || "x").slice(0, 16) + ".json", "application/json");
    });
  }

  async function loadRegistry(){
    if (!st.reg) {
      st.reg = await fetch("/api/v1/registry").then(r => r.json());
    }
    renderRegistry();
  }
  function renderRegistry(){
    if (!st.reg) return;
    const kw = (document.getElementById("regFilter").value || "").trim().toLowerCase();
    const cas = (st.reg.known_cas || []).filter(c => !kw || c.alias.toLowerCase().includes(kw) || c.display_name.toLowerCase().includes(kw) || c.issuer_sha256.toLowerCase().includes(kw));
    const caTb = document.getElementById("caTbody");
    caTb.innerHTML = cas.map(c => `
      <tr>
        <td>${esc(c.alias)}</td>
        <td>${esc(c.display_name)}</td>
        <td class="break muted">${esc(c.issuer_sha256)}</td>
        <td class="right"><button type="button" class="ca-cp-btn" data-sha="${esc(c.issuer_sha256)}">Copy SHA-256</button></td>
      </tr>`).join("");
    caTb.querySelectorAll(".ca-cp-btn").forEach(b => b.addEventListener("click", () => copySafe(b.getAttribute("data-sha"), "Issuer SHA-256")));

    const logs = (st.reg.ct_logs || []).filter(l => !kw || l.operator.toLowerCase().includes(kw) || l.name.toLowerCase().includes(kw) || String(l.log_id_16).includes(kw) || (l.base_url || "").toLowerCase().includes(kw));
    document.getElementById("logTbody").innerHTML = logs.map(l => `
      <tr class="${l.excluded ? "muted" : ""}">
        <td>${l.log_id_16}</td>
        <td>${esc(l.operator)}</td>
        <td>${esc(l.name)}${l.excluded ? " [excluded]" : ""}</td>
        <td>${esc(l.protocol)}</td>
        <td class="right">${Number(l.tree_size || 0).toLocaleString()}</td>
        <td class="break muted">${esc(l.base_url)}</td>
      </tr>`).join("");
  }

  async function loadSettings(){
    try {
      const [sys, mcp] = await Promise.all([
        fetch("/api/v1/status").then(r => r.json()),
        fetch("/api/v1/mcp/agents").then(r => r.json())
      ]);
      document.getElementById("tokBadge").textContent = (sys.hf_token_masked || "not set") + (sys.hf_token_source ? " (" + sys.hf_token_source + ")" : "");
      document.getElementById("sysPaths").innerHTML =
        `<dt>Home Directory</dt><dd>${esc(sys.ctq_home)}</dd>` +
        `<dt>Config File</dt><dd>${esc(sys.config_path)}</dd>` +
        `<dt>Cache Directory</dt><dd>${esc(sys.cache_dir)}</dd>` +
        `<dt>Staged MCP Binary</dt><dd>${esc(mcp.staged_binary || "")}</dd>`;
      document.getElementById("cacheCards").innerHTML =
        `<div class="box"><div class="muted" style="font-size:12px">Cached Footers</div><div class="stat-num">${sys.cache_files || 0}</div></div>` +
        `<div class="box"><div class="muted" style="font-size:12px">Cache Size</div><div class="stat-num">${fmtBytes(sys.cache_bytes || 0)}</div></div>` +
        `<div class="box"><div class="muted" style="font-size:12px">Session RX</div><div class="stat-num">${fmtBytes(sys.h2_bytes || 0)}</div></div>`;

      const tb = document.getElementById("mcpTbody");
      tb.innerHTML = (mcp.agents || []).map(a => `
        <tr>
          <td>${esc(a.display_name)}</td>
          <td>${esc(a.id)}</td>
          <td class="${a.detected ? "ok" : "muted"}">${a.detected ? "Yes" : "No"}</td>
          <td class="${a.installed ? "ok" : "muted"}">${a.installed ? "Installed" : "Not installed"}</td>
          <td class="break muted">${esc(a.config_path)}</td>
          <td class="right"><button type="button" class="mcp-act-btn" data-id="${esc(a.id)}" data-inst="${a.installed ? "1" : "0"}">${a.installed ? "Remove" : "Install"}</button></td>
        </tr>`).join("");
      tb.querySelectorAll(".mcp-act-btn").forEach(b => b.addEventListener("click", async () => {
        const id = b.getAttribute("data-id");
        const act = b.getAttribute("data-inst") === "1" ? "uninstall" : "install";
        await mutateMcp(act, id);
      }));
    } catch (err) { showErr(err.message); }
  }

  async function mutateMcp(action, target){
    const r = await fetch("/api/v1/mcp/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, target })
    }).then(x => x.json());
    if (!r.ok) showErr(r.error || "MCP update failed");
    else toast("MCP configurations updated");
    loadSettings();
  }

  document.getElementById("brandBtn").addEventListener("click", () => { st.mode = "search"; syncNav(); showView("search"); });
  document.querySelectorAll(".nav-tab").forEach(b => b.addEventListener("click", () => {
    const m = b.getAttribute("data-nav");
    st.mode = m; syncNav();
    if (m === "registry") showView("registry");
    else if (m === "settings") showView("settings");
    else { showView("search"); if (document.getElementById("qInput").value.trim()) runQuery(); }
  }));
  document.getElementById("searchForm").addEventListener("submit", e => { e.preventDefault(); runQuery(); });
  document.getElementById("toggleFltBtn").addEventListener("click", () => document.getElementById("fltDrawer").classList.toggle("hidden"));
  ["fltValidity","fltType","fltRole","fltLevel","fltAlg","fltLimit","fltIssuer","fltCountry","fltGrep","fltSpki","fltAki","fltSince","fltUntil","fltDedup","fltExact"].forEach(id => {
    document.getElementById(id).addEventListener("change", updateFltBadge);
    document.getElementById(id).addEventListener("input", updateFltBadge);
  });
  document.getElementById("resetFltBtn").addEventListener("click", () => {
    document.getElementById("fltValidity").value = "all";
    document.getElementById("fltType").value = "all";
    document.getElementById("fltRole").value = "all";
    document.getElementById("fltLevel").value = "";
    document.getElementById("fltAlg").value = "";
    document.getElementById("fltLimit").value = "100";
    ["fltIssuer","fltCountry","fltGrep","fltSpki","fltAki","fltSince","fltUntil"].forEach(id => document.getElementById(id).value = "");
    document.getElementById("fltDedup").checked = true;
    document.getElementById("fltExact").checked = false;
    updateFltBadge();
    toast("Filters reset");
  });
  document.getElementById("closeErrBtn").addEventListener("click", hideErr);
  document.getElementById("backSearchBtn").addEventListener("click", () => showView("search"));
  document.getElementById("backCertBtn").addEventListener("click", () => showView("cert"));
  document.getElementById("regFilter").addEventListener("input", renderRegistry);
  document.getElementById("expJsonBtn").addEventListener("click", () => {
    if (st.exportData) dlBlob(JSON.stringify(st.exportData, null, 2), "ctquery-" + st.exportKind + ".json", "application/json");
  });
  document.getElementById("expCsvBtn").addEventListener("click", () => {
    const rows = st.exportData;
    if (!rows || !rows.length) return;
    const keys = Object.keys(rows[0]).filter(k => typeof rows[0][k] !== "object");
    const lines = [keys.join(",")];
    for (const r of rows) lines.push(keys.map(k => `"${String(r[k] ?? "").replace(/"/g, '""')}"`).join(","));
    dlBlob(lines.join("\n"), "ctquery-" + st.exportKind + ".csv", "text/csv;charset=utf-8");
  });
  document.getElementById("saveTokBtn").addEventListener("click", async () => {
    const inp = document.getElementById("tokInput");
    await fetch("/api/v1/auth", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hf_token: inp.value.trim() }) });
    inp.value = ""; toast("HF Token saved"); loadSettings();
  });
  document.getElementById("clearTokBtn").addEventListener("click", async () => {
    await fetch("/api/v1/auth", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hf_token: "" }) });
    document.getElementById("tokInput").value = ""; toast("HF Token cleared"); loadSettings();
  });
  document.getElementById("refreshSetBtn").addEventListener("click", loadSettings);
  document.getElementById("clearCacheBtn").addEventListener("click", async () => {
    await fetch("/api/v1/cache/clear", { method: "POST" });
    toast("Cache cleared"); loadSettings();
  });
  document.getElementById("installDetMcpBtn").addEventListener("click", () => mutateMcp("install", "detected"));
  document.getElementById("installAllMcpBtn").addEventListener("click", () => mutateMcp("install", "all"));
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
      if (st.view === "cert_full") showView("cert");
      else if (st.view === "cert") showView("search");
    } else if (e.key === "/" && document.activeElement !== document.getElementById("qInput") && st.view === "search") {
      e.preventDefault(); document.getElementById("qInput").focus();
    }
  });
  updateFltBadge();
})();
</script>
</body>
</html>
)HTML";

void handle_http_client(srv_sock_t cs) {
    static constexpr size_t kMaxHeaderBytes = 65536;
    static constexpr size_t kMaxBodyBytes = 2 * 1024 * 1024;

    std::vector<char> buf(32768);
    std::string raw;
    size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos && raw.size() < kMaxHeaderBytes) {
#if defined(_WIN32)
        int n = recv(cs, buf.data(), static_cast<int>(buf.size()), 0);
#else
        ssize_t n = recv(cs, buf.data(), buf.size(), 0);
#endif
        if (n <= 0) { srv_close(cs); return; }
        raw.append(buf.data(), static_cast<size_t>(n));
        hdr_end = raw.find("\r\n\r\n");
    }
    if (hdr_end == std::string::npos) { srv_close(cs); return; }

    std::string_view hdr_sv(raw.data(), hdr_end);
    size_t fl = hdr_sv.find("\r\n");
    std::string_view req_line = hdr_sv.substr(0, fl);
    size_t s1 = req_line.find(' ');
    size_t s2 = (s1 == std::string_view::npos) ? std::string_view::npos : req_line.find(' ', s1 + 1);
    if (s1 == std::string_view::npos || s2 == std::string_view::npos) { srv_close(cs); return; }

    std::string method(req_line.substr(0, s1));
    std::string full_target(req_line.substr(s1 + 1, s2 - s1 - 1));

    size_t content_len = 0;
    bool bad_content_len = false;
    std::string origin_hdr;
    size_t pos = (fl == std::string_view::npos) ? hdr_sv.size() : (fl + 2);
    while (pos < hdr_sv.size()) {
        size_t nl = hdr_sv.find("\r\n", pos);
        std::string_view ln = (nl == std::string_view::npos) ? hdr_sv.substr(pos) : hdr_sv.substr(pos, nl - pos);
        size_t c = ln.find(':');
        if (c != std::string_view::npos) {
            std::string_view hname = ln.substr(0, c);
            std::string_view hval = ln.substr(c + 1);
            if (iequals(hname, "content-length")) {
                if (!parse_strict_content_length(hval, kMaxBodyBytes, content_len)) {
                    bad_content_len = true;
                }
            } else if (iequals(hname, "origin")) {
                origin_hdr = trim_sv(hval);
            }
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 2;
    }

    auto send_and_close = [&](int code, const std::string& ctype, const std::string& body_out, bool allow_cors) {
        const char* reason = (code == 200) ? " OK" :
                             (code == 202) ? " Accepted" :
                             (code == 204) ? " No Content" :
                             (code == 400) ? " Bad Request" :
                             (code == 403) ? " Forbidden" :
                             (code == 404) ? " Not Found" :
                             (code == 413) ? " Payload Too Large" : " Response";
        std::string hdr = "HTTP/1.1 " + std::to_string(code) + reason + "\r\n";
        hdr += "Content-Type: " + ctype + "\r\n";
        if (allow_cors) {
            hdr += "Access-Control-Allow-Origin: *\r\n";
            hdr += "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n";
            hdr += "Access-Control-Allow-Headers: Content-Type, Authorization\r\n";
        }
        hdr += "Content-Length: " + std::to_string(body_out.size()) + "\r\n";
        hdr += "Connection: close\r\n\r\n";

        std::string pkt = hdr + body_out;
        size_t sent = 0;
        while (sent < pkt.size()) {
#if defined(_WIN32)
            int n = send(cs, pkt.data() + sent, static_cast<int>(pkt.size() - sent), 0);
#else
            ssize_t n = send(cs, pkt.data() + sent, pkt.size() - sent, 0);
#endif
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
        srv_close(cs);
    };

    if (bad_content_len) {
        send_and_close(400, "application/json; charset=utf-8", "{\"ok\":false,\"error\":\"Invalid or oversized Content-Length\"}", false);
        return;
    }

    size_t body_off = hdr_end + 4;
    while (raw.size() < body_off + content_len) {
#if defined(_WIN32)
        int n = recv(cs, buf.data(), static_cast<int>(buf.size()), 0);
#else
        ssize_t n = recv(cs, buf.data(), buf.size(), 0);
#endif
        if (n <= 0) break;
        raw.append(buf.data(), static_cast<size_t>(n));
    }
    if (raw.size() < body_off + content_len) {
        send_and_close(400, "application/json; charset=utf-8", "{\"ok\":false,\"error\":\"Truncated request body\"}", false);
        return;
    }
    std::string_view body(raw.data() + body_off, content_len);

    std::string path = full_target, qs;
    size_t qm = full_target.find('?');
    if (qm != std::string::npos) {
        path = full_target.substr(0, qm);
        qs = full_target.substr(qm + 1);
    }
    auto params = parse_query_params(qs);

    int code = 200;
    std::string ctype = "application/json; charset=utf-8";
    std::string resp_body;
    bool allow_cors = true;

    auto build_opts_from_params = [&]() -> std::string {
        JsonWriter ow;
        ow.begin_obj();
        if (params.count("limit")) ow.kv_i64("limit", std::clamp<int64_t>(std::atoll(params["limit"].c_str()), 1, 2000));
        if (params.count("valid")) ow.kv_bool("valid_only", params["valid"] == "1" || params["valid"] == "true");
        if (params.count("expired")) ow.kv_bool("expired_only", params["expired"] == "1" || params["expired"] == "true");
        if (params.count("final")) ow.kv_bool("final_only", params["final"] == "1" || params["final"] == "true");
        if (params.count("precert")) ow.kv_bool("precert_only", params["precert"] == "1" || params["precert"] == "true");
        if (params.count("ca")) ow.kv_bool("ca_only", params["ca"] == "1" || params["ca"] == "true");
        if (params.count("leaf")) ow.kv_bool("leaf_only", params["leaf"] == "1" || params["leaf"] == "true");
        if (params.count("exact")) ow.kv_bool("exact_only", params["exact"] == "1" || params["exact"] == "true");
        if (params.count("dedup")) ow.kv_bool("deduplicate", !(params["dedup"] == "0" || params["dedup"] == "false"));
        if (params.count("subs")) ow.kv_bool("include_subdomains", params["subs"] == "1" || params["subs"] == "true");
        if (params.count("stats")) ow.kv_bool("with_stats", params["stats"] == "1" || params["stats"] == "true");
        if (params.count("grep")) ow.kv_str("grep", params["grep"]);
        if (params.count("spki")) ow.kv_str("spki", params["spki"]);
        if (params.count("aki")) ow.kv_str("aki", params["aki"]);
        if (params.count("alg")) ow.kv_str("pubkey_alg", params["alg"]);
        if (params.count("val")) ow.kv_str("validation_level", params["val"]);
        if (params.count("issuer")) ow.kv_str("issuer_contains", params["issuer"]);
        if (params.count("country")) ow.kv_str("country", params["country"]);
        if (params.count("since")) ow.kv_str("since", params["since"]);
        if (params.count("until")) ow.kv_str("until", params["until"]);
        ow.end_obj();
        return ow.buf;
    };

    if (method == "OPTIONS") {
        code = 204;
    } else if (path == "/" || path == "/index.html") {
        ctype = "text/html; charset=utf-8";
        resp_body = kEmbeddedWebUI;
        allow_cors = false;
    } else if (path == "/api/v1/search") {
        resp_body = take_json(ctq_search_json(params["q"].c_str(), build_opts_from_params().c_str()));
    } else if (path == "/api/v1/subs") {
        std::string d = params.count("domain") ? params["domain"] : params["q"];
        params["stats"] = "1";
        resp_body = take_json(ctq_subs_json(d.c_str(), build_opts_from_params().c_str()));
    } else if (path == "/api/v1/inspect") {
        resp_body = take_json(ctq_inspect_json(params["domain"].c_str(), params["sha256"].c_str()));
    } else if (path == "/api/v1/origin") {
        int idx = params.count("idx") ? std::atoi(params["idx"].c_str()) : -1;
        resp_body = take_json(ctq_origin_json(params["domain"].c_str(), params["sha256"].c_str(), idx));
    } else if (path == "/api/v1/tls") {
        std::string hp = params.count("host") ? params["host"] : params["q"];
        resp_body = take_json(ctq_probe_tls_json(hp.c_str()));
    } else if (path == "/api/v1/route") {
        resp_body = take_json(ctq_route_json(params["domain"].c_str()));
    } else if (path == "/api/v1/registry" || path == "/api/v1/logs" || path == "/api/v1/cas") {
        resp_body = take_json(ctq_registry_json(params["q"].c_str(), 1));
    } else if (path == "/api/v1/status") {
        allow_cors = false;
        int cfiles = 0;
        int64_t cbytes = 0;
        get_ctq_cache_stats(cfiles, cbytes);
        auto ti = resolve_hf_token();
        JsonWriter jw;
        jw.begin_obj();
        jw.kv_bool("ok", true);
        jw.kv_str("display_name", CTQ_DISPLAY_NAME);
        jw.kv_str("version", CTQ_VERSION_STR);
        jw.kv_str("ctq_home", get_ctq_home_dir());
        jw.kv_str("config_path", get_ctq_config_path());
        jw.kv_str("cache_dir", get_ctq_cache_dir());
        jw.kv_i64("cache_files", cfiles);
        jw.kv_i64("cache_bytes", cbytes);
        jw.kv_str("hf_token_masked", ti.masked);
        jw.kv_str("hf_token_source", ti.source);
        jw.kv_i64("h2_requests", HttpPool::instance().total_requests());
        jw.kv_i64("h2_bytes", HttpPool::instance().total_bytes());
        jw.kv_i64("cache_hits", Engine::instance().main_store().total_cache_hits());
        jw.end_obj();
        resp_body = jw.buf;
    } else if (path == "/api/v1/auth") {
        allow_cors = false;
        if (method == "POST") {
            if (!is_local_origin_safe(origin_hdr)) {
                send_and_close(403, ctype, "{\"ok\":false,\"error\":\"Cross-origin mutation denied\"}", false);
                return;
            }
            JsonVal jv;
            if (!parse_json(body, jv) || jv.type != JsonVal::OBJ) {
                send_and_close(400, ctype, "{\"ok\":false,\"error\":\"Invalid JSON payload\"}", false);
                return;
            }
            ctq_save_hf_token(jv.get_str("hf_token").c_str());
        }
        resp_body = take_json(ctq_get_hf_token_status_json());
    } else if (path == "/api/v1/cache/clear" && method == "POST") {
        allow_cors = false;
        if (!is_local_origin_safe(origin_hdr)) {
            send_and_close(403, ctype, "{\"ok\":false,\"error\":\"Cross-origin mutation denied\"}", false);
            return;
        }
        ctq_clear_cache();
        resp_body = "{\"ok\":true}";
    } else if (path == "/api/v1/mcp/agents") {
        allow_cors = false;
        if (method == "POST") {
            if (!is_local_origin_safe(origin_hdr)) {
                send_and_close(403, ctype, "{\"ok\":false,\"error\":\"Cross-origin mutation denied\"}", false);
                return;
            }
            JsonVal jv;
            if (!parse_json(body, jv) || jv.type != JsonVal::OBJ) {
                send_and_close(400, ctype, "{\"ok\":false,\"error\":\"Invalid JSON payload\"}", false);
                return;
            }
            std::string act = to_lower_ascii(jv.get_str("action"));
            std::string tgt = jv.get_str("target", "detected");
            if (act == "install") install_mcp_agents(tgt, "");
            else if (act == "uninstall" || act == "remove") uninstall_mcp_agents(tgt);
        }
        resp_body = mcp_agents_status_json();
    } else if (path == "/api/v1/openapi.json") {
        resp_body = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"CTQuery API\",\"version\":\"" CTQ_VERSION_STR "\"},"
                    "\"paths\":{\"/api/v1/search\":{},\"/api/v1/subs\":{},\"/api/v1/inspect\":{},\"/api/v1/origin\":{},\"/api/v1/tls\":{},\"/api/v1/route\":{},\"/api/v1/registry\":{},\"/mcp\":{}}}";
    } else if (path == "/mcp" && method == "POST") {
        resp_body = handle_mcp_jsonrpc_request(body);
        if (resp_body.empty()) code = 202;
    } else {
        code = 404;
        resp_body = "{\"ok\":false,\"error\":\"Not found\"}";
    }

    send_and_close(code, ctype, resp_body, allow_cors);
}

} // namespace

std::string handle_mcp_jsonrpc_request(std::string_view req_body) {
    JsonVal req;
    if (!parse_json(req_body, req) || req.type != JsonVal::OBJ) {
        return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}";
    }
    std::string method = req.get_str("method");
    const JsonVal* id_val = req.get("id");

    if (!id_val) return "";

    auto write_id = [&](JsonWriter& jw) {
        jw.key("id");
        if (id_val->type == JsonVal::STR) jw.val_str(id_val->str);
        else if (id_val->type == JsonVal::NUM && id_val->is_int) jw.val_i64(id_val->i64);
        else if (id_val->type == JsonVal::NUM) jw.val_f64(id_val->num);
        else jw.val_null();
    };

    JsonWriter jw;
    jw.begin_obj();
    jw.kv_str("jsonrpc", "2.0");
    write_id(jw);

    if (method == "initialize") {
        jw.key("result");
        jw.begin_obj();
        jw.kv_str("protocolVersion", "2024-11-05");
        jw.key("capabilities");
        jw.begin_obj();
        jw.key("tools"); jw.begin_obj(); jw.end_obj();
        jw.end_obj();
        jw.key("serverInfo");
        jw.begin_obj();
        jw.kv_str("name", "ctq");
        jw.kv_str("title", CTQ_DISPLAY_NAME);
        jw.kv_str("version", CTQ_VERSION_STR);
        jw.end_obj();
        jw.end_obj();
        jw.end_obj();
        return jw.buf;
    }

    if (method == "ping") {
        jw.key("result"); jw.begin_obj(); jw.end_obj();
        jw.end_obj();
        return jw.buf;
    }

    if (method == "tools/list") {
        static const char* kToolsJson = R"JSON({"tools":[
{"name":"ctq_search","description":"Unified Certificate Transparency query by domain, wildcard, SHA-256, SKI, CA:serial, spki:/aki:, IPv4/IPv6/CIDR, organization, URL, or tls:// live handshake","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"},"valid_only":{"type":"boolean"},"expired_only":{"type":"boolean"},"final_only":{"type":"boolean"},"precert_only":{"type":"boolean"},"ca_only":{"type":"boolean"},"leaf_only":{"type":"boolean"},"exact_only":{"type":"boolean"},"deduplicate":{"type":"boolean"},"validation_level":{"type":"string"},"pubkey_alg":{"type":"string"},"issuer_contains":{"type":"string"},"country":{"type":"string"},"spki":{"type":"string"},"aki":{"type":"string"},"since":{"type":"string"},"until":{"type":"string"},"grep":{"type":"string"}},"required":["query"]}},
{"name":"ctq_subdomains","description":"Enumerate subdomains under a base domain from miniopendata/tls-ct","inputSchema":{"type":"object","properties":{"domain":{"type":"string"},"valid_only":{"type":"boolean"},"limit":{"type":"integer"},"grep":{"type":"string"}},"required":["domain"]}},
{"name":"ctq_inspect","description":"Read all 49 columns, full SAN list, and paired precert/final certificate for a single certificate","inputSchema":{"type":"object","properties":{"primary_domain":{"type":"string"},"sha256":{"type":"string"}},"required":["sha256"]}},
{"name":"ctq_origin_fetch","description":"Fetch raw PEM/DER certificate and issuer chain from upstream RFC 6962 or Static-CT log origin and verify SHA-256","inputSchema":{"type":"object","properties":{"primary_domain":{"type":"string"},"sha256":{"type":"string"}},"required":["sha256"]}},
{"name":"ctq_probe_tls","description":"Perform a live TLS 1.2/1.3 handshake against host:port and cross-check against CT records","inputSchema":{"type":"object","properties":{"host_port":{"type":"string"}},"required":["host_port"]}},
{"name":"ctq_route","description":"Compute deterministic shard routing path across the 256 main Parquet shards","inputSchema":{"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]}},
{"name":"ctq_registry","description":"List built-in 66 CT log origins and 21 known intermediate CAs","inputSchema":{"type":"object","properties":{"filter":{"type":"string"}}}}
]})JSON";
        jw.key("result");
        jw.val_raw_json(kToolsJson);
        jw.end_obj();
        return jw.buf;
    }

    if (method == "tools/call") {
        const JsonVal* params = req.get("params");
        if (!params || params->type != JsonVal::OBJ) {
            jw.key("error");
            jw.begin_obj();
            jw.kv_i64("code", -32602);
            jw.kv_str("message", "Invalid params");
            jw.end_obj();
            jw.end_obj();
            return jw.buf;
        }
        std::string tname = params->get_str("name");
        const JsonVal* args = params->get("arguments");

        std::string out_txt;
        bool is_err = false;

        auto args_to_opts = [&]() -> std::string {
            if (!args || args->type != JsonVal::OBJ) return "{}";
            JsonWriter ow;
            ow.begin_obj();
            ow.kv_i64("limit", std::clamp<int64_t>(args->get_i64("limit", 100), 1, 2000));
            ow.kv_bool("valid_only", args->get_bool("valid_only", false));
            ow.kv_bool("expired_only", args->get_bool("expired_only", false));
            ow.kv_bool("final_only", args->get_bool("final_only", false));
            ow.kv_bool("precert_only", args->get_bool("precert_only", false));
            ow.kv_bool("ca_only", args->get_bool("ca_only", false));
            ow.kv_bool("leaf_only", args->get_bool("leaf_only", false));
            ow.kv_bool("exact_only", args->get_bool("exact_only", false));
            ow.kv_bool("deduplicate", args->get_bool("deduplicate", true));
            ow.kv_bool("with_stats", true);
            ow.kv_str_opt("validation_level", args->get_str("validation_level"));
            ow.kv_str_opt("pubkey_alg", args->get_str("pubkey_alg"));
            ow.kv_str_opt("issuer_contains", args->get_str("issuer_contains"));
            ow.kv_str_opt("country", args->get_str("country"));
            ow.kv_str_opt("spki", args->get_str("spki"));
            ow.kv_str_opt("aki", args->get_str("aki"));
            ow.kv_str_opt("since", args->get_str("since"));
            ow.kv_str_opt("until", args->get_str("until"));
            ow.kv_str_opt("grep", args->get_str("grep"));
            ow.end_obj();
            return ow.buf;
        };

        if (tname == "ctq_search") {
            out_txt = take_json(ctq_search_json(args ? args->get_str("query").c_str() : "", args_to_opts().c_str()));
        } else if (tname == "ctq_subdomains") {
            out_txt = take_json(ctq_subs_json(args ? args->get_str("domain").c_str() : "", args_to_opts().c_str()));
        } else if (tname == "ctq_inspect") {
            out_txt = take_json(ctq_inspect_json(args ? args->get_str("primary_domain").c_str() : "",
                                                 args ? args->get_str("sha256").c_str() : ""));
        } else if (tname == "ctq_origin_fetch") {
            out_txt = take_json(ctq_origin_json(args ? args->get_str("primary_domain").c_str() : "",
                                                args ? args->get_str("sha256").c_str() : "", -1));
        } else if (tname == "ctq_probe_tls") {
            out_txt = take_json(ctq_probe_tls_json(args ? args->get_str("host_port").c_str() : ""));
        } else if (tname == "ctq_route") {
            out_txt = take_json(ctq_route_json(args ? args->get_str("domain").c_str() : ""));
        } else if (tname == "ctq_registry") {
            out_txt = take_json(ctq_registry_json(args ? args->get_str("filter").c_str() : "", 1));
        } else {
            is_err = true;
            out_txt = "{\"error\":\"Unknown tool: " + json_escape(tname) + "\"}";
        }

        jw.key("result");
        jw.begin_obj();
        jw.kv_bool("isError", is_err);
        jw.key("content");
        jw.begin_arr();
        jw.begin_obj();
        jw.kv_str("type", "text");
        jw.kv_str("text", out_txt);
        jw.end_obj();
        jw.end_arr();
        jw.end_obj();
        jw.end_obj();
        return jw.buf;
    }

    jw.key("error");
    jw.begin_obj();
    jw.kv_i64("code", -32601);
    jw.kv_str("message", "Method not found");
    jw.end_obj();
    jw.end_obj();
    return jw.buf;
}

static bool read_binary_line(FILE* f, std::string& out, size_t max_len, bool& overflow) {
    out.clear();
    overflow = false;
    int ch = 0;
    while ((ch = std::fgetc(f)) != EOF) {
        if (!overflow) {
            if (out.size() < max_len) out.push_back(static_cast<char>(ch));
            else overflow = true;
        }
        if (ch == '\n') return true;
    }
    return !out.empty() || overflow;
}

int run_mcp_stdio() {
    sync_mcp_binary_if_needed();
    static constexpr size_t kMaxStdioMsg = 8 * 1024 * 1024;
    std::string line;
    bool overflow = false;
    while (read_binary_line(stdin, line, kMaxStdioMsg, overflow)) {
        if (overflow) {
            const char* err_resp = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Message exceeds maximum size\"}}\n";
            std::fputs(err_resp, stdout);
            std::fflush(stdout);
            continue;
        }
        std::string trimmed = trim_sv(line);
        if (trimmed.empty()) continue;

        if (istarts_with(trimmed, "content-length:")) {
            size_t clen = 0;
            if (!parse_strict_content_length(std::string_view(trimmed).substr(15), kMaxStdioMsg, clen)) {
                const char* err_resp = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Invalid Content-Length\"}}\n";
                std::fputs(err_resp, stdout);
                std::fflush(stdout);
                continue;
            }
            std::string hdr_line;
            bool hdr_ovf = false;
            while (read_binary_line(stdin, hdr_line, 65536, hdr_ovf)) {
                if (trim_sv(hdr_line).empty()) break;
            }
            std::string payload(clen, '\0');
            size_t got = std::fread(payload.data(), 1, clen, stdin);
            if (got < clen) break;
            std::string out = handle_mcp_jsonrpc_request(payload);
            if (!out.empty()) {
                std::fprintf(stdout, "Content-Length: %zu\r\n\r\n", out.size());
                std::fwrite(out.data(), 1, out.size(), stdout);
                std::fflush(stdout);
            }
            continue;
        }

        std::string out = handle_mcp_jsonrpc_request(trimmed);
        if (!out.empty()) {
            std::fwrite(out.data(), 1, out.size(), stdout);
            std::fputc('\n', stdout);
            std::fflush(stdout);
        }
    }
    return 0;
}

int run_http_server(std::string_view listen_addr) {
    sync_mcp_binary_if_needed();
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    std::string host = "127.0.0.1";
    int port = 8080;
    std::string la = trim_sv(listen_addr);
    if (!la.empty()) {
        size_t col = la.rfind(':');
        if (col != std::string::npos) {
            if (col > 0) host = la.substr(0, col);
            port = std::atoi(la.substr(col + 1).c_str());
        } else {
            port = std::atoi(la.c_str());
        }
    }

    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    char ps[16];
    std::snprintf(ps, sizeof(ps), "%d", port);
    if (getaddrinfo(host == "0.0.0.0" ? nullptr : host.c_str(), ps, &hints, &res) != 0 || !res) {
        std::fprintf(stderr, "Failed to resolve listen address %s:%d\n", host.c_str(), port);
        return 1;
    }

    srv_sock_t ls = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (ls == kSrvBadSock) { freeaddrinfo(res); return 1; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    if (bind(ls, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0 || listen(ls, 64) != 0) {
        std::fprintf(stderr, "Failed to bind %s:%d\n", host.c_str(), port);
        freeaddrinfo(res);
        srv_close(ls);
        return 1;
    }
    freeaddrinfo(res);

    std::printf("%s v%s server listening on http://%s:%d  (MCP: http://%s:%d/mcp)\n",
                CTQ_DISPLAY_NAME, CTQ_VERSION_STR, host.c_str(), port, host.c_str(), port);
    std::fflush(stdout);

    while (true) {
        srv_sock_t cs = accept(ls, nullptr, nullptr);
        if (cs == kSrvBadSock) continue;
        std::thread(handle_http_client, cs).detach();
    }
    return 0;
}

} // namespace ctq
