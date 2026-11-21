"""Landing page and per-file report for ``netsteg scan``.

The flow follows the familiar file-analysis-portal pattern: one page to submit a
file, search by hash or sweep a folder, and a permanent report page per file
(``/file/<sha256>``) with a detection summary and Detection / Details / Relations /
History tabs. Everything is rendered on the analyst's own computer; nothing is
sent anywhere.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from jinja2 import ChainableUndefined, Environment

from netsteg.safe_text import jinja_finalize
from netsteg.theme import (APP_MENU, ASSISTANT_WIDGET, MENU_CSS, MENU_JS, THEME_CSS, THEME_HEAD, THEME_SWITCH, USER_MENU, icon,
                           logo, nonced)

LAYER_INFO = {
    "structural": ("Structural", "Layer 1", "PNG structure: data after IEND, private or oversized chunks, CRC errors"),
    "chi_square": ("Chi-square", "Layer 2", "Pairs-of-values test for sequential LSB replacement"),
    "rs": ("RS analysis", "Layer 2", "Regular/Singular groups estimate of LSB payload"),
    "spa": ("Sample pair analysis", "Layer 2", "Sample-pair estimate of LSB payload"),
    "ml": ("ML model", "Layer 3", "SPAM-lite features per colour channel, trained classifier"),
}
LAYER_ORDER = ["structural", "chi_square", "rs", "spa", "ml"]

# Artifacts differ by source (upload, capture, disk), so a missing field renders empty.
# Every printed string loses control and bidi characters (netsteg.safe_text): file names,
# chunk types, payload text and capture names come from evidence.
_ENV = Environment(autoescape=True, undefined=ChainableUndefined, finalize=jinja_finalize)

_BASE_CSS = THEME_CSS + MENU_CSS + r"""

* { box-sizing:border-box; }
html { font-size:clamp(15px, calc(8px + .5vw), 18px); }
body { margin:0; background:var(--bg); color:var(--text); line-height:1.45; -webkit-font-smoothing:antialiased;
       font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
.muted { color:var(--muted); }
[hidden] { display:none !important; }
.topbar { height:52px; display:flex; align-items:center; gap:1rem; padding:0 1.25rem; background:var(--topbar); border-bottom:1px solid var(--border); position:sticky; top:0; z-index:5; }
.topbar .logo { display:flex; align-items:center; gap:.5rem; font-weight:700; color:var(--text); }
.topbar .logo svg { width:28px; height:28px; }
.topsearch { flex:1; max-width:900px; position:relative; }
.topsearch input { width:100%; background:var(--input); border:1px solid var(--border); border-radius:6px; color:var(--text);
                   padding:.5rem .8rem .5rem 2.1rem; font:inherit; font-size:.85rem; }
.topsearch input:focus { outline:none; border-color:var(--accent); }
.topsearch svg { position:absolute; left:.7rem; top:50%; transform:translateY(-50%); width:15px; height:15px; color:var(--muted); }
.nav { display:flex; gap:1rem; margin-left:auto; align-items:center; font-size:.85rem; }
.nav a { color:var(--muted); } .nav a:hover, .nav a.on { color:var(--text); text-decoration:none; }
.who { display:flex; align-items:center; gap:.5rem; }
.avatar { width:28px; height:28px; border-radius:50%; display:grid; place-items:center; font-weight:700; font-size:.8rem; color:#fff;
          background:linear-gradient(135deg,var(--accent-2),#6366f1); text-transform:uppercase; }
.btn { display:inline-flex; align-items:center; gap:.4rem; background:var(--surface-2); color:var(--text); border:1px solid var(--border-2);
       border-radius:6px; padding:.45rem .85rem; font:inherit; font-size:.85rem; cursor:pointer; white-space:nowrap; }
.btn:hover { border-color:var(--border-3); text-decoration:none; }
.btn.primary { background:var(--accent-2); border-color:var(--accent-2); color:var(--on-accent); font-weight:600; }
.btn.outline { background:transparent; border-color:var(--accent); color:var(--accent); }
.btn.on { border-color:var(--accent); color:var(--accent); }
.btn.danger.on { border-color:var(--high); color:var(--high-text); }
.btn:disabled { opacity:.5; cursor:not-allowed; }
body { min-height:100vh; display:flex; flex-direction:column; }
body > main { flex:1 0 auto; width:100%; }
.site-footer { flex-shrink:0; margin-top:4rem; border-top:1px solid var(--border); background:var(--surface-2); color:var(--muted); font-size:.85rem; }
.site-footer .fwrap { max-width:1240px; margin:0 auto; padding:2.5rem 1.25rem 2rem; display:grid; grid-template-columns:1.6fr 1fr 1fr 1fr; gap:2rem; }
.site-footer .fbrand { display:flex; flex-direction:column; gap:.7rem; }
.site-footer .fbrand .ns-logo { width:38px; height:38px; }
.site-footer .fbrand b { color:var(--text); font-size:1rem; letter-spacing:.04em; }
.site-footer .fbrand p { margin:0; max-width:320px; line-height:1.5; font-size:.82rem; }
.site-footer h4 { margin:0 0 .8rem; color:var(--text); font-size:.74rem; letter-spacing:.08em; text-transform:uppercase; }
.site-footer .fcol a, .site-footer .fcol span { display:block; color:var(--muted); margin:0 0 .5rem; font-size:.84rem; }
.site-footer .fcol a:hover { color:var(--accent); text-decoration:none; }
.site-footer .fbottom { border-top:1px solid var(--border); }
.site-footer .fbottom div { max-width:1240px; margin:0 auto; padding:1rem 1.25rem; display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; font-size:.76rem; }
.site-footer #auditHead { flex-basis:100%; word-break:break-all; }
.site-footer .dot { display:inline-block; width:7px; height:7px; border-radius:50%; background:var(--low); margin-right:.4rem; vertical-align:middle; box-shadow:0 0 0 3px rgb(var(--low-rgb) / .18); }
@media (max-width:820px) { .site-footer .fwrap { grid-template-columns:1fr 1fr; } .site-footer .fbrand { grid-column:1/-1; } }
"""

_LOGO = logo(28)

_TOPBAR = """
<div class="topbar">
  """ + APP_MENU + """
  <form class="topsearch" action="/search" method="get" role="search">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
    <input name="q" value="{{ q }}" placeholder="SHA-256, SHA-1, MD5, artifact ID or file name" aria-label="Search" autocomplete="off" spellcheck="false">
  </form>
  <nav class="nav">
    {{ theme_switch|safe }}
    """ + USER_MENU + """
  </nav>
</div>
""" + MENU_JS + """
"""

_FOOTER = """
<footer class="site-footer">
  <div class="fwrap">
    <div class="fbrand">{{ logo|safe }}<b>NETSTEG</b>
      <p>Find the hidden payload before it finds you. Layered steganalysis of images and network captures, run entirely on this computer.</p></div>
    <div class="fcol"><h4>Product</h4><a href="/">Scan a file</a><a href="/?tab=search">Search by hash</a>{% if is_admin %}<a href="/?tab=folder">Sweep a folder</a>{% endif %}<a href="/dashboard">All results</a><a href="/network">Network view</a><a href="/case">Case report</a><a href="/evaluation">Evaluation</a><a href="/downloads">Download and versions</a></div>
    <div class="fcol"><h4>Help</h4><a href="/support">Support</a><a href="/support#start">Getting started</a><a href="/support#faq">FAQ</a><a href="{{ repo }}/issues/new" target="_blank" rel="noopener">Report a problem</a></div>
    <div class="fcol"><h4>Project</h4><a href="{{ repo }}" target="_blank" rel="noopener">Source on GitHub</a><span>M.S. Cybersecurity Capstone</span><span>Group 6 · Fall 2026</span></div>
  </div>
  <div class="fbottom"><div><span>© 2026 NetSteg-Triage · v{{ version }}</span>
    <span><span class="dot"></span>Running locally{% if describe %} · {{ describe }}{% endif %}</span>
    {% if audit_head %}<span class="mono" id="auditHead" title="Copy into your case notes as an external anchor; netsteg audit verify --anchor checks it">Audit chain head {{ audit_head }}</span>{% endif %}</div></div>
</footer>
""" + ASSISTANT_WIDGET + """
"""

HOME = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Scan</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.hero-bg { position:relative; overflow:hidden; }
.hero-bg::before { content:""; position:absolute; inset:-30% -10% auto; height:620px; pointer-events:none;
  background:radial-gradient(closest-side at 50% 40%, rgb(var(--accent-rgb) / .16), transparent 70%),
             radial-gradient(closest-side at 80% 10%, rgb(var(--med-rgb) / .07), transparent 70%); }
.hero-bg::after { content:""; position:absolute; inset:0 0 auto; height:520px; pointer-events:none; opacity:.35;
  background-image:linear-gradient(var(--border) 1px, transparent 1px), linear-gradient(90deg, var(--border) 1px, transparent 1px);
  background-size:44px 44px; -webkit-mask-image:radial-gradient(ellipse at 50% 0%, #000 20%, transparent 70%); mask-image:radial-gradient(ellipse at 50% 0%, #000 20%, transparent 70%); }
.hero { position:relative; z-index:1; max-width:820px; margin:0 auto; padding:4rem 1.25rem 0; text-align:center; }
.eyebrow { display:inline-flex; align-items:center; gap:.5rem; font-size:.75rem; color:var(--text-2); border:1px solid var(--border-2);
           background:var(--surface); border-radius:999px; padding:.3rem .8rem; margin-bottom:1.4rem; }
.eyebrow i { width:7px; height:7px; border-radius:50%; background:var(--low); box-shadow:0 0 0 3px rgb(var(--low-rgb) / .2); }
.wordmark { display:flex; align-items:center; justify-content:center; gap:1rem; }
.wordmark svg { width:76px; height:76px; }
.wordmark h1 { margin:0; font-size:3.4rem; letter-spacing:.06em; font-weight:300; }
.wordmark h1 b { font-weight:700; color:var(--accent); }
.tagline { color:var(--muted); max-width:520px; margin:1.25rem auto 2.25rem; font-size:.95rem; }
.tabs { display:flex; border-bottom:1px solid var(--border); }
.tabs button { flex:1; background:none; border:0; border-bottom:2px solid transparent; color:var(--muted); font:inherit;
               font-size:.82rem; font-weight:600; letter-spacing:.08em; padding:.85rem 0; cursor:pointer; }
.tabs button.on { color:var(--accent); border-bottom-color:var(--accent); }
.panel { padding:2rem 0 .5rem; }
.card { background:var(--surface); border:1px solid var(--border); border-radius:16px; box-shadow:0 18px 40px rgb(var(--shadow-rgb) / .18); }
.features { position:relative; z-index:1; max-width:1100px; margin:3.5rem auto 0; padding:0 1.25rem;
            display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:1rem; }
.feat { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:1.1rem 1.15rem; text-align:left; }
.feat .ic { width:34px; height:34px; border-radius:9px; display:grid; place-items:center; background:rgb(var(--accent-rgb) / .12); color:var(--accent); margin-bottom:.7rem; }
.feat .ic svg { width:18px; height:18px; }
.feat b { display:block; font-size:.92rem; margin-bottom:.25rem; } .feat span { color:var(--muted); font-size:.8rem; line-height:1.45; }
.stats { display:flex; justify-content:center; gap:2.5rem; margin-top:1.4rem; color:var(--muted); font-size:.8rem; }
.stats b { display:block; color:var(--text); font-size:1.35rem; font-variant-numeric:tabular-nums; }
@media (max-width:900px) { .features { grid-template-columns:1fr 1fr; } }
@media (max-width:520px) { .features { grid-template-columns:1fr; } .wordmark h1 { font-size:2.4rem; } }
.dropzone { border:1.5px dashed var(--border-2); border-radius:14px; padding:2rem 1.25rem 1.5rem; background:var(--surface-2);
             transition:background .15s, border-color .15s; }
.dropzone.over { border-color:var(--accent); background:rgb(var(--accent-rgb) / .06); }
.fileicon { display:block; width:96px; height:84px; margin:0 auto 1.1rem; color:var(--muted); }
.types { display:inline-flex; border:1px solid var(--border-2); border-radius:8px; overflow:hidden; margin:1.1rem 0 0; }
.types button { background:var(--surface-2); color:var(--muted); border:0; border-right:1px solid var(--border-2); font:inherit; font-size:.8rem;
                padding:.45rem .9rem; cursor:pointer; }
.types button:last-child { border-right:0; }
.types button.on { background:rgb(var(--accent-rgb) / .12); color:var(--accent); font-weight:600; }
.types button:disabled { opacity:.4; cursor:not-allowed; }
.typehelp { color:var(--muted); font-size:.78rem; margin-top:.5rem; min-height:1.2em; }
.note { color:var(--muted); font-size:.78rem; max-width:560px; margin:1.6rem auto 0; }
.note b { color:var(--text); font-weight:600; }
.bigsearch { display:flex; gap:.5rem; max-width:620px; margin:0 auto; }
.bigsearch input, .folder input { flex:1; background:var(--surface-2); border:1px solid var(--border-2); border-radius:8px; color:var(--text);
                   padding:.7rem .9rem; font:inherit; }
.bigsearch input:focus, .folder input:focus { outline:none; border-color:var(--accent); }
.folder { display:flex; gap:.5rem; max-width:620px; margin:0 auto; }
.folder input { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.85rem; }
.chk { display:flex; justify-content:center; gap:.4rem; align-items:center; font-size:.8rem; color:var(--muted); margin-top:.75rem; }
.status { margin:1.25rem auto 0; max-width:620px; text-align:left; font-size:.85rem; }
.status:empty { display:none; }
.job { display:flex; gap:.6rem; align-items:center; padding:.35rem .6rem; border:1px solid var(--border); border-radius:6px; margin-bottom:.35rem; background:var(--surface-2); }
.job .n { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.job.err { border-color:rgb(var(--high-rgb) / .5); color:var(--high-text); }
.spin { width:13px; height:13px; border-radius:50%; border:2px solid var(--border-2); border-top-color:var(--accent); animation:spin .8s linear infinite; flex:none; }
@keyframes spin { to { transform:rotate(360deg); } }
.bar { height:6px; border-radius:3px; background:var(--border); overflow:hidden; position:relative; margin-top:.5rem; }
.bar i { position:absolute; top:0; bottom:0; width:30%; background:var(--accent); animation:indet 1.3s ease-in-out infinite; }
@keyframes indet { 0% { left:-30%; } 100% { left:100%; } }
.recent { max-width:760px; margin:3rem auto 0; padding:0 1.25rem; }
.recent h2 { font-size:.72rem; letter-spacing:.08em; text-transform:uppercase; color:var(--muted); margin:0 0 .6rem; }
.recent a.row { display:grid; grid-template-columns:44px 1fr auto auto; gap:.8rem; align-items:center; padding:.55rem .75rem;
                border:1px solid var(--border); border-radius:8px; margin-bottom:.4rem; background:var(--surface); color:var(--text); }
.recent a.row:hover { border-color:var(--border-2); text-decoration:none; }
.recent img { width:44px; height:32px; object-fit:cover; border-radius:4px; background:var(--topbar); }
.recent .nm { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.recent .nm small { display:block; color:var(--muted); font-size:.72rem; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
.pill { font-size:.72rem; font-weight:700; padding:.15rem .55rem; border-radius:999px; }
.pill.high { background:rgb(var(--high-rgb) / .14); color:var(--high-text); } .pill.medium { background:rgb(var(--med-rgb) / .14); color:var(--med-text); }
.pill.low { background:rgb(var(--low-rgb) / .12); color:var(--low-text); }
.ratio { font-size:.78rem; color:var(--muted); font-variant-numeric:tabular-nums; }
.results { max-width:760px; margin:2rem auto 0; padding:0 1.25rem; }
</style></head><body>
""" + _TOPBAR + r"""
<main>
<div class="hero-bg">
<section class="hero">
  <div class="eyebrow"><i></i>Runs locally · nothing leaves this computer</div>
  <div class="wordmark">{{ hero_logo|safe }}<h1>NET<b>STEG</b></h1></div>
  <p class="tagline">Analyse suspicious images and network captures for hidden data. Every file is checked by
     structural, statistical and machine-learning layers, and gets its own report.</p>

  <div class="card" style="padding:0 1.5rem 1rem">
  <div class="tabs" role="tablist">
    <button role="tab" data-tab="file" class="on">FILE</button>
    <button role="tab" data-tab="search">SEARCH</button>
    {% if is_admin %}<button role="tab" data-tab="folder">FOLDER</button>{% endif %}
  </div>

  <section class="panel" data-panel="file">
    <div class="dropzone" id="dz">
      <svg class="fileicon" viewBox="0 0 96 84" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">
        <path d="M30 6h26l14 14v58H30z"/><path d="M56 6v14h14"/><path d="M8 34h80" style="stroke:var(--accent)" stroke-width="3"/>
        <rect x="38" y="44" width="24" height="20" rx="2"/><circle cx="45" cy="51" r="2.6"/><path d="M38 61l8-7 6 5 4-3 6 5"/></svg>
      <button class="btn outline" id="choose" type="button" style="padding:.6rem 2.2rem">Choose file</button>
      <input type="file" id="fileInput" multiple accept=".png,.jpg,.jpeg,.bmp,.gif,.tif,.tiff,.webp,.pcap,.pcapng,.cap,image/*" hidden>
      <div class="muted" style="font-size:.8rem;margin-top:.7rem">or drop images (PNG, JPEG, BMP, GIF, TIFF, WebP) or a .pcap / .pcapng capture anywhere on this page</div>
      <div><div class="types" role="radiogroup" aria-label="Scan type">
        <button type="button" data-type="quick">Quick</button>
        <button type="button" data-type="standard">Standard</button>
        <button type="button" data-type="deep">Deep</button>
      </div></div>
      <div class="typehelp" id="typeHelp"></div>
    </div>
    <div class="status" id="status"></div>
  </section>

  <section class="panel" data-panel="search" hidden>
    <form class="bigsearch" action="/search" method="get">
      <input name="q" placeholder="SHA-256, SHA-1, MD5, artifact ID or part of a file name" autocomplete="off" spellcheck="false">
      <button class="btn primary" type="submit">Search</button>
    </form>
    <p class="note">Search everything already scanned in this session. An exact hash opens that file's report.</p>
  </section>

{% if is_admin %}  <section class="panel" data-panel="folder" hidden>
    <div class="folder">
      <input id="folderPath" value="{{ home }}" spellcheck="false" aria-label="Folder">
      <button class="btn primary" id="sweepGo" type="button">Sweep folder</button>
    </div>
    <label class="chk"><input type="checkbox" id="sweepSys"> Include system &amp; app folders</label>
    <div class="status" id="sweepStatus"></div>
    <p class="note">Scans every image (PNG, JPEG, BMP, GIF, TIFF, WebP) under the folder with the selected scan type, in the background. Hidden, system
       and app folders and images under 64×64 are skipped unless included.</p>
  </section>{% endif %}
  </div>

  <p class="note">Files are analysed <b>on this computer only</b> and are never uploaded anywhere. Each scan is copied
     into the case folder as a working copy and recorded in the audit log{% if user %} under <b>{{ user }}</b>{% endif %}.</p>
  {% if total %}<div class="stats"><span><b>{{ total }}</b>files scanned</span><span><b style="color:var(--high-text)">{{ high }}</b>high suspicion</span>
    <span><b>{{ decided }}</b>reviewed</span></div>{% endif %}
</section>
</div>

<section class="features">
  <div class="feat"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M9 21V9"/></svg></div>
    <b>Five detection layers</b><span>Structure, chi-square, RS, SPA and a trained ML model, each explained in the report.</span></div>
  <div class="feat"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12h16M4 6h16M4 18h10"/></svg></div>
    <b>Carves network traffic</b><span>Pulls images out of HTTP, SMTP, FTP and SMB captures, uploads included.</span></div>
  <div class="feat"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 17l6-6 4 4 8-8"/><path d="M14 7h7v7"/></svg></div>
    <b>Ranked for triage</b><span>Every file gets a suspicion score and tier, so the riskiest evidence comes first.</span></div>
  <div class="feat"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/></svg></div>
    <b>Chain of custody</b><span>SHA-256 hashes, analyst sign-in and an audit log of every scan and decision.</span></div>
</section>

{% if recent %}
<section class="recent">
  <h2>Recent scans</h2>
  {% for r in recent %}
  <a class="row" href="/file/{{ r.sha256 }}">
    <img src="/{{ r.image }}" alt="" loading="lazy">
    <span class="nm">{{ r.filename }}<small>{{ r.sha256[:16] }}… · {{ r.scan_type|default('', true) }}</small></span>
    <span class="ratio">{{ r.fired }}/{{ r.ran }} layers</span>
    <span class="pill {{ r.tier }}">{{ r.tier|upper }}</span>
  </a>
  {% endfor %}
  <p style="text-align:right;font-size:.82rem"><a href="/dashboard">All {{ total }} results →</a></p>
</section>
{% endif %}
</main>

""" + _FOOTER + r"""

<script>
(function () {
  var TYPES = {{ scan_types|tojson }};
  var HELP = { quick: 'Structural checks only: data after IEND, hidden chunks, damaged files. Instant.',
               standard: 'Adds chi-square, RS and SPA to find pixel (LSB) hiding. About a second per image.',
               deep: 'Every layer, including the trained ML model. Slowest, most thorough.' };
  var type = 'standard';
  try { type = localStorage.getItem('netsteg-scan-type') || 'standard'; } catch (e) {}
  var tbtn = Array.prototype.slice.call(document.querySelectorAll('.types button'));
  function pick(t) {
    if (TYPES.indexOf(t) < 0) t = 'standard';
    type = t;
    tbtn.forEach(function (b) { b.classList.toggle('on', b.dataset.type === t); });
    document.getElementById('typeHelp').textContent = HELP[t];
    try { localStorage.setItem('netsteg-scan-type', t); } catch (e) {}
  }
  tbtn.forEach(function (b) {
    if (TYPES.indexOf(b.dataset.type) < 0) { b.disabled = true; b.title = 'Needs a trained model: run `netsteg demo` once'; }
    b.addEventListener('click', function () { pick(b.dataset.type); });
  });
  pick(type);

  var tabs = Array.prototype.slice.call(document.querySelectorAll('.tabs button'));
  function openTab(t) {
    tabs.forEach(function (x) { x.classList.toggle('on', x === t); });
    document.querySelectorAll('[data-panel]').forEach(function (p) { p.hidden = p.dataset.panel !== t.dataset.tab; });
  }
  tabs.forEach(function (t) { t.addEventListener('click', function () { openTab(t); }); });
  var want = new URLSearchParams(location.search).get('tab');
  tabs.forEach(function (t) { if (t.dataset.tab === want) openTab(t); });

  var status = document.getElementById('status');
  function job(name) {
    var d = document.createElement('div'); d.className = 'job';
    var s = document.createElement('span'); s.className = 'spin'; d.appendChild(s);
    var n = document.createElement('span'); n.className = 'n'; n.textContent = name; d.appendChild(n);
    var m = document.createElement('span'); m.className = 'muted'; m.textContent = type + ' scan…'; d.appendChild(m);
    status.appendChild(d);
    return { done: function (txt, err) { s.remove(); m.textContent = txt; if (err) d.classList.add('err'); } };
  }
  function send(files) {
    files = Array.prototype.slice.call(files); if (!files.length) return;
    status.textContent = '';
    var last = null, chain = Promise.resolve();
    files.forEach(function (f) {
      chain = chain.then(function () {
        var j = job(f.name);
        return fetch('/api/scan', { method: 'POST', headers: { 'X-Filename': encodeURIComponent(f.name), 'X-Scan-Type': type }, body: f })
          .then(function (r) { if (r.status === 401) { location.href = '/login'; throw 'signed out'; } return r.json().then(function (x) { return { ok: r.ok, x: x }; }); })
          .then(function (res) { if (res.ok) { j.done('✓ ' + res.x.message); last = res.x; } else j.done(res.x.error || 'failed', true); })
          .catch(function (e) { j.done(String(e), true); });
      });
    });
    chain.then(function () {
      if (!last) return;
      if (files.length === 1 && last.report) location.href = last.report;
      else location.href = '/dashboard';
    });
  }
  var input = document.getElementById('fileInput');
  document.getElementById('choose').addEventListener('click', function () { input.click(); });
  input.addEventListener('change', function () { send(input.files); input.value = ''; });
  var dz = document.getElementById('dz');
  document.addEventListener('dragover', function (e) { e.preventDefault(); dz.classList.add('over'); });
  document.addEventListener('dragleave', function (e) { if (!e.relatedTarget) dz.classList.remove('over'); });
  document.addEventListener('drop', function (e) { e.preventDefault(); dz.classList.remove('over'); send(e.dataTransfer.files); });

  var sw = document.getElementById('sweepStatus');
  function poll() {
    fetch('/api/sweep').then(function (r) { return r.json(); }).then(function (st) {
      sw.textContent = '';
      var line = document.createElement('div');
      line.textContent = (st.running ? 'Sweeping ' : 'Done: ') + st.root + ' · ' + (st.pngs_found || 0) + ' PNGs found · ' +
        (st.scanned || 0) + ' scanned · ' + ((st.counts || {}).high || st.high || 0) + ' high';
      sw.appendChild(line);
      if (st.running) {
        var b = document.createElement('div'); b.className = 'bar'; b.appendChild(document.createElement('i')); sw.appendChild(b);
        setTimeout(poll, 1000);
      } else location.href = '/dashboard';
    });
  }
  var go = document.getElementById('sweepGo');     // only administrators get the Folder tab
  if (go) go.addEventListener('click', function () {
    fetch('/api/sweep', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: document.getElementById('folderPath').value, scan_type: type,
                             include_system: document.getElementById('sweepSys').checked }) })
      .then(function (r) { return r.json(); })
      .then(function (j) { if (j.error) { sw.textContent = j.error; } else poll(); });
  });
})();
</script>
</body></html>
"""

FILE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ a.filename }} · NetSteg report</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:1240px; margin:0 auto; padding:1.75rem 1.25rem 0; }
.summary { display:grid; grid-template-columns:170px 1fr; gap:1.75rem; background:var(--surface); border:1px solid var(--border);
           border-radius:10px; padding:1.4rem 1.6rem; align-items:center; }
.gauge { position:relative; width:150px; height:150px; }
.gauge svg { width:150px; height:150px; transform:rotate(-90deg); }
.gauge .num { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; }
.gauge .num b { font-size:2.5rem; line-height:1; font-weight:750; }
.gauge .num span { font-size:.95rem; color:var(--muted); margin-top:.2rem; }
.gauge.high .num b { color:var(--high); } .gauge.medium .num b { color:var(--med); } .gauge.low .num b { color:var(--low); }
.verdict { display:flex; align-items:center; gap:.6rem; padding:.55rem .85rem; border-radius:8px; font-size:.92rem; margin-bottom:.9rem; }
.verdict.high { background:rgb(var(--high-rgb) / .1); border:1px solid rgb(var(--high-rgb) / .45); color:var(--high-text); }
.verdict.medium { background:rgb(var(--med-rgb) / .1); border:1px solid rgb(var(--med-rgb) / .45); color:var(--med-text); }
.verdict.low { background:rgb(var(--low-rgb) / .08); border:1px solid rgb(var(--low-rgb) / .4); color:var(--low-text); }
.verdict svg { width:18px; height:18px; flex:none; }
.meta { display:grid; grid-template-columns:1fr auto; gap:1rem; align-items:start; }
.meta h1 { font-size:1.15rem; margin:0 0 .25rem; word-break:break-all; }
.meta .hash { font-size:.8rem; color:var(--muted); word-break:break-all; }
.tags { display:flex; gap:.35rem; flex-wrap:wrap; margin-top:.6rem; }
.tag { font-size:.72rem; padding:.15rem .5rem; border-radius:5px; background:var(--surface-2); border:1px solid var(--border-2); color:var(--text-2); }
.tag.red { border-color:rgb(var(--high-rgb) / .5); color:var(--high-text); }
.facts { display:grid; grid-template-columns:repeat(4,auto); gap:.1rem 1.6rem; font-size:.8rem; text-align:right; }
.facts dt { color:var(--muted); } .facts dd { margin:0 0 .5rem; font-weight:600; }
.thumb { width:100%; max-height:170px; object-fit:contain; border-radius:8px; border:1px solid var(--border);
         background:repeating-conic-gradient(var(--check-1) 0% 25%, var(--check-2) 0% 50%) 50%/14px 14px; }
.actions { display:flex; gap:.45rem; flex-wrap:wrap; margin-top:.9rem; }
.tabbar { display:flex; gap:0; border-bottom:1px solid var(--border); margin:1.6rem 0 0; }
.tabbar button { background:none; border:0; border-bottom:2px solid transparent; color:var(--muted); font:inherit; font-size:.8rem;
                 letter-spacing:.08em; font-weight:600; padding:.8rem 1.3rem; cursor:pointer; }
.tabbar button.on { color:var(--accent); border-bottom-color:var(--accent); }
.tabbar .count { background:var(--surface-2); border-radius:999px; padding:0 .4rem; margin-left:.35rem; font-size:.7rem; }
.pane { padding:1.25rem 0; }
.box { background:var(--surface); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:1rem; }
.box h3 { margin:0; padding:.75rem 1rem; font-size:.78rem; letter-spacing:.07em; text-transform:uppercase; color:var(--muted);
          border-bottom:1px solid var(--border); background:var(--surface-2); display:flex; justify-content:space-between; }
.engines { display:grid; grid-template-columns:1fr 1fr; }
.engine { display:grid; grid-template-columns:1fr auto; gap:.2rem 1rem; padding:.8rem 1rem; border-bottom:1px solid var(--border); }
.engine:nth-child(odd) { border-right:1px solid var(--border); }
.engine .nm { font-weight:600; } .engine .nm small { color:var(--muted); font-weight:400; margin-left:.4rem; font-size:.75rem; }
.engine .res { display:flex; align-items:center; gap:.4rem; font-size:.85rem; font-weight:600; justify-self:end; }
.engine .res svg { width:16px; height:16px; }
.engine .res.flag { color:var(--high-text); } .engine .res.held { color:var(--med-text); } .engine .res.clean { color:var(--low-text); } .engine .res.skip { color:var(--muted); font-weight:500; }
.engine .why { grid-column:1/-1; color:var(--muted); font-size:.78rem; }
.engine .meter { grid-column:1/-1; position:relative; height:5px; border-radius:3px; background:var(--border); margin:.3rem 0 .1rem; }
.engine .meter i { position:absolute; left:0; top:0; bottom:0; border-radius:3px; background:var(--accent); }
.engine.flagged .meter i { background:var(--high); }
.engine .meter b { position:absolute; top:-3px; bottom:-3px; width:2px; background:var(--text); }
table.kv { width:100%; border-collapse:collapse; font-size:.85rem; }
table.kv th { text-align:left; color:var(--muted); font-weight:500; width:220px; padding:.55rem 1rem; border-bottom:1px solid var(--border); vertical-align:top; }
table.kv td { padding:.55rem 1rem; border-bottom:1px solid var(--border); word-break:break-all; }
table.kv tr:last-child th, table.kv tr:last-child td { border-bottom:0; }
table.list { width:100%; border-collapse:collapse; font-size:.85rem; }
table.list th { text-align:left; color:var(--muted); font-size:.7rem; letter-spacing:.07em; text-transform:uppercase; padding:.55rem 1rem; border-bottom:1px solid var(--border); }
table.list td { padding:.55rem 1rem; border-bottom:1px solid var(--border); }
.pill { font-size:.7rem; font-weight:700; padding:.12rem .5rem; border-radius:999px; }
.pill.high { background:rgb(var(--high-rgb) / .14); color:var(--high-text); } .pill.medium { background:rgb(var(--med-rgb) / .14); color:var(--med-text); }
.pill.low { background:rgb(var(--low-rgb) / .12); color:var(--low-text); }
.empty { padding:1.2rem 1rem; color:var(--muted); font-size:.85rem; }
.anat-wrap { padding:1rem; }
.anat-bar { display:flex; height:44px; border-radius:8px; overflow:hidden; border:1px solid var(--border-2); background:var(--surface-2); }
.seg { display:flex; align-items:center; justify-content:center; min-width:3px; border-right:1px solid var(--surface); font-size:.68rem; font-weight:700; letter-spacing:.04em; overflow:hidden; }
.seg i { font-style:normal; white-space:nowrap; }
.seg.sig { background:var(--border-3); }
.seg.critical { background:rgb(var(--accent-rgb) / .55); color:var(--on-accent); }
.seg.standard { background:var(--border-2); color:var(--text-2); }
.seg.vendor { background:rgb(var(--low-rgb) / .45); }
.seg.suspicious, .seg.broken { background:var(--high); color:#fff; }
.seg.trailing { background:repeating-linear-gradient(45deg, var(--high) 0 6px, rgb(var(--high-rgb) / .6) 6px 12px); color:#fff; }
.legend { display:flex; flex-wrap:wrap; gap:1rem; margin:.7rem 0 .9rem; font-size:.78rem; color:var(--muted); }
.legend .k { display:inline-block; width:12px; height:12px; border-radius:3px; vertical-align:-2px; margin-right:.35rem; }
.k.critical { background:rgb(var(--accent-rgb) / .55); } .k.standard { background:var(--border-2); } .k.vendor { background:rgb(var(--low-rgb) / .45); }
.k.suspicious { background:var(--high); } .k.trailing { background:repeating-linear-gradient(45deg, var(--high) 0 3px, rgb(var(--high-rgb) / .6) 3px 6px); }
table.list tr.warn td { color:var(--high-text); }
.planes { display:grid; grid-template-columns:1fr 1fr 300px; gap:1rem; padding:1rem; align-items:start; }
.planes figure { margin:0; } .planes img { width:100%; border-radius:8px; border:1px solid var(--border); image-rendering:pixelated;
  background:repeating-conic-gradient(var(--check-1) 0% 25%, var(--check-2) 0% 50%) 50%/14px 14px; display:block; }
.planes figcaption { font-size:.78rem; color:var(--muted); margin-top:.35rem; text-align:center; }
.ctl-label { font-size:.7rem; letter-spacing:.07em; text-transform:uppercase; color:var(--muted); margin:.2rem 0 .4rem; }
.seg-btns { display:flex; flex-wrap:wrap; border:1px solid var(--border-2); border-radius:8px; overflow:hidden; margin-bottom:.8rem; width:fit-content; }
.seg-btns button { background:var(--surface-2); border:0; border-right:1px solid var(--border-2); color:var(--text-2); font:inherit; font-size:.8rem; padding:.35rem .65rem; cursor:pointer; }
.seg-btns button:last-child { border-right:0; } .seg-btns button.on { background:rgb(var(--accent-rgb) / .15); color:var(--accent); font-weight:700; }
.noise { display:grid; grid-template-columns:48px 1fr 46px; gap:.5rem; align-items:center; font-size:.78rem; margin-bottom:.35rem; }
.nbar { position:relative; height:8px; border-radius:4px; background:var(--border); }
.nbar i { position:absolute; left:0; top:0; bottom:0; border-radius:4px; background:var(--accent); }
.nbar b { position:absolute; right:0; top:-3px; bottom:-3px; width:2px; background:var(--text); }
.hint { font-size:.78rem; color:var(--muted); line-height:1.5; margin:.6rem 0 0; }
.hist { padding:1rem; } .hist canvas { width:100%; display:block; }
.payload.flagged { border-color:rgb(var(--high-rgb) / .5); }
.pf { font-style:normal; font-size:.65rem; padding:.1rem .45rem; border-radius:999px; background:rgb(var(--high-rgb) / .14); color:var(--high-text); margin-left:.4rem; }
.pl-body { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1.1fr); gap:1rem; padding:1rem; }
.pl-type { font-weight:700; font-size:1.02rem; } .pl-id p { margin:.3rem 0 .6rem; color:var(--text-2); font-size:.88rem; }
.ent { display:grid; grid-template-columns:auto 1fr auto; gap:.6rem; align-items:center; font-size:.78rem; color:var(--muted); margin:.4rem 0 .8rem; }
.ebar { height:8px; border-radius:4px; background:var(--border); overflow:hidden; } .ebar i { display:block; height:100%; background:linear-gradient(90deg, var(--low), var(--med), var(--high)); }
.files { margin:.2rem 0 .8rem; padding-left:1.1rem; font-size:.82rem; }
pre.txt, pre.hex { margin:0; background:var(--surface-2); border:1px solid var(--border); border-radius:6px; padding:.6rem .75rem; font-size:.75rem;
  overflow:auto; max-height:260px; white-space:pre; color:var(--text-2); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
pre.txt { white-space:pre-wrap; margin-bottom:.8rem; }
pre.hex .o { color:var(--muted); } pre.hex .a { color:var(--accent); }
.hexd summary { cursor:pointer; font-size:.8rem; color:var(--muted); margin-bottom:.4rem; }
.attack { display:grid; grid-template-columns:repeat(auto-fill, minmax(260px, 1fr)); gap:.75rem; padding:1rem; }
.ttp { display:flex; flex-direction:column; gap:.2rem; border:1px solid var(--border-2); border-radius:10px; padding:.75rem .85rem; color:var(--text); background:var(--surface-2); }
.ttp:hover { border-color:var(--accent); text-decoration:none; }
.ttp .tid { font-weight:700; color:var(--accent); } .ttp .tac { font-size:.68rem; letter-spacing:.07em; text-transform:uppercase; color:var(--muted); }
.ttp .why { font-size:.8rem; color:var(--text-2); }
@media (max-width:980px) { .planes { grid-template-columns:1fr 1fr; } .plane-ctl { grid-column:1/-1; } .pl-body { grid-template-columns:1fr; } }
.tabbar .count.hot { background:rgb(var(--high-rgb) / .16); color:var(--high-text); }
.lim { padding:1rem; } .lim .lead { margin:0 0 1rem; color:var(--text-2); font-size:.9rem; line-height:1.55; max-width:860px; }
.limchart { width:100%; max-width:860px; display:block; margin:1rem 0 .4rem; }
.limchart .ax { stroke:var(--border-2); } .limchart .gl { stroke:var(--border); stroke-dasharray:3 4; }
.limchart text { font-size:11px; fill:var(--muted); font-family:Inter,sans-serif; }
.limchart .th-h { stroke:var(--high); stroke-dasharray:6 4; } .limchart .th-m { stroke:var(--med); stroke-dasharray:6 4; }
.limchart .s0 { stroke:var(--accent); } .limchart .s1 { stroke:var(--text-2); }
.limchart .pt0 { fill:var(--accent); } .limchart .pt1 { fill:var(--text-2); }
.limchart .ln { fill:none; stroke-width:2.5; }
.limsum { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:.75rem; max-width:860px; }
.limsum div { border:1px solid var(--border-2); border-radius:10px; padding:.75rem .9rem; font-size:.86rem; color:var(--text-2); }
.limsum b { display:block; color:var(--text); margin-bottom:.15rem; } .limsum i.sw { display:inline-block; width:18px; height:3px; vertical-align:middle; margin-right:.4rem; border-radius:2px; }
.verdict-card { border-radius:12px; padding:1.3rem 1.4rem; margin-bottom:1rem; border:1px solid var(--border); background:var(--surface); }
.verdict-card.high { border-color:rgb(var(--high-rgb) / .5); background:linear-gradient(135deg, rgb(var(--high-rgb) / .10), var(--surface) 60%); }
.verdict-card.medium { border-color:rgb(var(--med-rgb) / .5); background:linear-gradient(135deg, rgb(var(--med-rgb) / .10), var(--surface) 60%); }
.verdict-card.low { border-color:rgb(var(--low-rgb) / .45); background:linear-gradient(135deg, rgb(var(--low-rgb) / .08), var(--surface) 60%); }
.vc-head { display:flex; gap:1rem; align-items:flex-start; }
.vc-icon { flex:none; width:46px; height:46px; border-radius:12px; display:grid; place-items:center; }
.verdict-card.high .vc-icon { background:rgb(var(--high-rgb) / .15); color:var(--high-text); }
.verdict-card.medium .vc-icon { background:rgb(var(--med-rgb) / .15); color:var(--med-text); }
.verdict-card.low .vc-icon { background:rgb(var(--low-rgb) / .14); color:var(--low-text); }
.vc-icon svg { width:26px; height:26px; }
.vc-label { font-size:.7rem; letter-spacing:.08em; text-transform:uppercase; color:var(--muted); }
.verdict-card h2 { margin:.15rem 0 .3rem; font-size:1.45rem; }
.verdict-card.high h2 { color:var(--high-text); } .verdict-card.medium h2 { color:var(--med-text); } .verdict-card.low h2 { color:var(--low-text); }
.verdict-card p { margin:0; color:var(--text-2); }
.vc-facts { display:grid; grid-template-columns:repeat(5, minmax(0,1fr)); gap:.75rem; margin-top:1.1rem; padding-top:1rem; border-top:1px solid var(--border); }
.vc-facts span { display:block; font-size:.7rem; letter-spacing:.06em; text-transform:uppercase; color:var(--muted); }
.vc-facts b { display:block; margin-top:.2rem; font-size:.92rem; }
.reasons { list-style:none; margin:0; padding:0; }
.reason { display:grid; grid-template-columns:120px 1fr; gap:1rem; padding:.85rem 1rem; border-bottom:1px solid var(--border); }
.reason:last-child { border-bottom:0; }
.reason p { margin:.25rem 0 0; color:var(--text-2); font-size:.88rem; line-height:1.5; }
.strength { align-self:start; justify-self:start; font-size:.68rem; font-weight:700; letter-spacing:.05em; text-transform:uppercase;
            padding:.2rem .55rem; border-radius:999px; background:var(--chip); color:var(--text-2); white-space:nowrap; }
.reason.decisive .strength, .reason.strong .strength { background:rgb(var(--high-rgb) / .14); color:var(--high-text); }
.reason.moderate .strength, .reason.held .strength { background:rgb(var(--med-rgb) / .14); color:var(--med-text); }
.reason.supporting .strength { background:rgb(var(--accent-rgb) / .14); color:var(--accent); }
.reason.none .strength { background:rgb(var(--low-rgb) / .12); color:var(--low-text); }
.reason.info .strength { background:rgb(var(--accent-rgb) / .10); color:var(--accent); }
.reason.none b, .reason.not-run b { font-weight:600; color:var(--text-2); }
.calc { padding:.9rem 1rem; } .calc p { margin:.2rem 0 .7rem; } .tablewrap { overflow-x:auto; }
.formula { background:var(--surface-2); border:1px solid var(--border); border-radius:6px; padding:.55rem .75rem; font-size:.85rem; overflow-x:auto; }
.vgrid { display:grid; grid-template-columns:1fr 1fr; gap:1rem; }
.steps, .caveats { margin:0; padding:.8rem 1rem .9rem 2.2rem; font-size:.88rem; line-height:1.55; color:var(--text-2); }
.steps li, .caveats li { margin-bottom:.45rem; }
@media (max-width:900px) { .vc-facts { grid-template-columns:1fr 1fr; } .vgrid { grid-template-columns:1fr; } .reason { grid-template-columns:1fr; gap:.4rem; } }
textarea { width:100%; min-height:64px; background:var(--surface-2); color:var(--text); border:1px solid var(--border-2); border-radius:6px;
           padding:.55rem; font:inherit; font-size:.85rem; margin-top:.6rem; }
.partial { margin:0 0 1rem; padding:.6rem .85rem; border-radius:8px; font-size:.82rem; background:rgb(var(--med-rgb) / .08);
           border:1px solid rgb(var(--med-rgb) / .4); color:var(--warn-text); display:flex; justify-content:space-between; gap:1rem; align-items:center; }
@media (max-width:900px) { .summary { grid-template-columns:1fr; justify-items:center; } .meta { grid-template-columns:1fr; }
                           .facts { text-align:left; grid-template-columns:repeat(2,auto); } .engines { grid-template-columns:1fr; }
                           .engine:nth-child(odd) { border-right:0; } }
.overlap-caution { margin:1rem 0 0; padding:.7rem 1rem; border-radius:10px; font-size:.86rem; line-height:1.5;
                   background:rgb(var(--med-rgb) / .08); border:1px solid rgb(var(--med-rgb) / .45); }
</style></head><body>
""" + _TOPBAR + r"""
<main class="wrap">
  <section class="summary">
    <div class="gauge {{ tier }}">
      <svg viewBox="0 0 36 36"><circle cx="18" cy="18" r="15.9" fill="none" style="stroke:var(--border)" stroke-width="3"/>
        {% if fired %}<circle cx="18" cy="18" r="15.9" fill="none" style="stroke:{{ ring }}" stroke-width="3" stroke-linecap="round"
                stroke-dasharray="{{ (100 * fired / ran) if ran else 0 }} 100"/>{% endif %}</svg>
      <div class="num"><b>{{ fired }}</b><span>/ {{ ran }}</span></div>
    </div>
    <div>
      <div class="verdict {{ tier }}">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          {% if tier == 'low' %}<path d="M20 6L9 17l-5-5"/>{% else %}<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>{% endif %}</svg>
        {% if fired %}<span><b>{{ fired }}</b> of {{ ran }} detection layers flagged this image for hidden data · suspicion
          <b>{{ '%.2f'|format(t.suspicion) }}</b> · <b>{{ tier|upper }}</b> · rank #{{ t.rank }} of {{ total }}</span>
        {% else %}<span>No detection layer flagged this image ({{ ran }} run) · suspicion <b>{{ '%.2f'|format(t.suspicion) }}</b> · {{ tier|upper }}</span>{% endif %}
      </div>
      <div class="meta">
        <div>
          <h1>{{ a.filename }}</h1>
          <div class="hash mono">{{ a.sha256 }}</div>
          <div class="tags">
            <span class="tag">png</span><span class="tag">{{ (a.scan_type or 'deep') }} scan</span>
            <span class="tag">{{ a.protocol or 'upload' }}</span>
            {% for f in flags %}<span class="tag red">{{ f }}</span>{% endfor %}
            {% if decision.decision %}<span class="tag {{ 'red' if decision.decision == 'escalated' else '' }}">{{ decision.decision }}</span>{% endif %}
          </div>
          <div class="actions">
            <button class="btn danger {{ 'on' if decision.decision == 'escalated' else '' }}" data-decide="escalated" type="button">Escalate</button>
            <button class="btn {{ 'on' if decision.decision == 'dismissed' else '' }}" data-decide="dismissed" type="button">Dismiss</button>
            {% if upgrades %}<button class="btn outline" type="button" id="rescan" data-type="{{ upgrades[-1] }}">Rescan ({{ upgrades[-1]|capitalize }})</button>{% endif %}
            <a class="btn" href="/{{ image }}" download="{{ a.artifact_id }}.png">Download</a>
            <a class="btn" href="/file/{{ a.sha256 }}.json">JSON</a>
          </div>
        </div>
        <dl class="facts">
          <div><dt>Size</dt><dd>{{ '{:,}'.format(a.size_bytes) }} B</dd></div>
          <div><dt>Dimensions</dt><dd>{{ a.width }}×{{ a.height }}</dd></div>
          <div><dt>Scanned</dt><dd>{{ (scanned_at or '')[:16].replace('T', ' ') }}</dd></div>
          <div><dt>By</dt><dd>{{ a.scanned_by or '—' }}</dd></div>
        </dl>
      </div>
    </div>
  </section>
  {% if a.alpha_note %}<div class="overlap-caution" role="note" id="alphaNote"><b>Note:</b> {{ a.alpha_note }}</div>{% endif %}
  {% if a.alternate_of %}<div class="overlap-caution" role="note" id="alternateNote"><b>Note:</b> alternate reassembly of
    {{ a.alternate_of }}: the last copy of conflicting TCP overlaps kept, as a receiver that keeps later copies would see it.</div>{% endif %}
  {% if (a.stream_conflicts or 0) > 0 %}<div class="overlap-caution" role="note" id="overlapCaution"><b>Caution:</b> {{ overlap_caution }}{% if a.other_copy_invalid %}; {{ other_copy_invalid }}{% endif %}.
    {{ a.stream_conflicts }} overlapping TCP segment{{ 's' if a.stream_conflicts != 1 else '' }} disagreed ({{ a.overlap_policy or 'first' }} copy kept).
    The score below is for the bytes recovered.</div>{% endif %}

  <div class="tabbar" role="tablist">
    <button class="on" data-tab="verdict">VERDICT</button>
    <button data-tab="detection">DETECTION</button>
    <button data-tab="visual">VISUAL</button>
    <button data-tab="payload">PAYLOAD{% if n_flagged_payloads %}<span class="count hot">{{ n_flagged_payloads }}</span>{% endif %}</button>
    <button data-tab="limits">LIMITS</button>
    <button data-tab="details">DETAILS</button>
    <button data-tab="relations">RELATIONS<span class="count">{{ related|length }}</span></button>
    <button data-tab="history">HISTORY<span class="count">{{ history|length }}</span></button>
  </div>

  <section class="pane" data-pane="verdict">
    {% set V = verdict %}
    <div class="verdict-card {{ V.tone }}">
      <div class="vc-head">
        <div class="vc-icon">{% if V.tone == 'low' %}<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/></svg>{% else %}<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v5M12 16h.01"/></svg>{% endif %}</div>
        <div>
          <div class="vc-label">Final verdict · all layers</div>
          <h2>{{ V.headline }}</h2>
          <p>{{ V.summary }}</p>
        </div>
      </div>
      <div class="vc-facts">
        <div><span>Suspicion</span><b>{{ '%.2f'|format(V.suspicion) }}</b></div>
        <div><span>Tier</span><b>{{ V.tier|upper }}</b></div>
        <div><span>Layers fired</span><b>{{ V.fired_layers|length }} of {{ ran }}</b></div>
        <div><span>Likely technique</span><b>{{ V.techniques|join('; ') }}</b></div>
        <div><span>Hidden data, estimated</span><b>{{ V.estimated_hidden or '—' }}</b></div>
      </div>
    </div>
    {% if V.attack %}<div class="box"><h3><span>MITRE ATT&amp;CK</span><span>techniques this points to</span></h3>
      <div class="attack">{% for t in V.attack %}<a class="ttp" href="{{ t.url }}" target="_blank" rel="noopener">
        <span class="tid mono">{{ t.id }}</span><span class="tac">{{ t.tactic }}</span><b>{{ t.name }}</b><span class="why">{{ t.why }}</span></a>{% endfor %}</div>
    </div>{% endif %}

    <div class="box"><h3><span>Why: the evidence, strongest first</span></h3>
      <ol class="reasons">
      {% for order in ['decisive', 'strong', 'moderate', 'supporting', 'held', 'info', 'none', 'not-run'] %}{% for f in V.findings if f.strength == order %}
        <li class="reason {{ f.strength }}">
          <span class="strength">{{ {'decisive': 'Decisive', 'strong': 'Strong', 'moderate': 'Moderate', 'supporting': 'Supporting', 'held': 'Held', 'info': 'How it was analysed', 'none': 'Nothing found', 'not-run': 'Not run'}[f.strength] }}</span>
          <div><b>{{ f.title }}</b>{% if f.body %}<p>{{ f.body }}</p>{% endif %}</div>
        </li>
      {% endfor %}{% endfor %}
      </ol>
    </div>

    <div class="box"><h3><span>How the score was worked out</span></h3>
      <div class="calc">
        <p>{{ V.score.rule }}</p>
        {% if V.score.terms %}
        <div class="tablewrap"><table class="list"><thead><tr><th>Layer that fired</th><th>Raw score</th><th>Fires above</th><th>Scaled</th><th>Weight</th><th>Contribution</th></tr></thead><tbody>
          {% for c in V.score.terms %}<tr><td>{{ c.layer }}</td><td class="mono">{{ '%.3f'|format(c.raw) }}</td><td class="mono">{{ '—' if c.threshold is none else '%.3f'|format(c.threshold) }}</td>
            <td class="mono">{{ '%.3f'|format(c.scaled) }}</td><td class="mono">{{ c.weight }}</td><td class="mono">{{ '%.3f'|format(c.contribution) }}</td></tr>{% endfor %}
        </tbody></table></div>
        <p class="mono formula">suspicion = {{ V.score.formula }}</p>{% endif %}
        <p class="muted">Tiers: {{ V.score.tiers }}. Held layers are shown but never counted.</p>
      </div>
    </div>

    <div class="vgrid">
      <div class="box"><h3><span>Recommended next steps</span></h3>
        <ol class="steps">{% for s in V.next_steps %}<li>{{ s }}</li>{% endfor %}</ol></div>
      <div class="box"><h3><span>What this result does not prove</span></h3>
        <ul class="caveats">{% for c in V.caveats %}<li>{{ c }}</li>{% endfor %}</ul></div>
    </div>
  </section>

  <section class="pane" data-pane="detection" hidden>
    {% if upgrades %}<div class="partial"><span>{{ (a.scan_type or '')|capitalize }} scan: {{ notrun|length }} layer(s) did not run, so a clean result
      here is not a clean bill of health.</span><button class="btn" type="button" data-click="rescan">Run them now</button></div>{% endif %}
    <div class="box">
      <h3><span>Detection layers</span><span>{{ fired }} flagged{% if n_held %} · {{ n_held }} held{% endif %} · {{ ran - fired - n_held }} clean · {{ notrun|length }} not run</span></h3>
      <div class="engines">
      {% for L in layers %}
        <div class="engine {{ 'flagged' if L.fired else '' }}">
          <div class="nm">{{ L.title }}<small>{{ L.group }}</small></div>
          {% if L.ran is false %}<div class="res skip">Not run</div>
          {% elif L.fired %}<div class="res flag"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>{{ L.label }}</div>
          {% elif L.held %}<div class="res held"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M10 9v6M14 9v6"/></svg>Held</div>
          {% else %}<div class="res clean"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/></svg>Undetected</div>{% endif %}
          {% if L.ran and L.score is not none and L.key != 'structural' %}
          <div class="meter"><i style="width: {{ [L.score * 100, 100]|min }}%"></i>{% if L.threshold is not none %}<b style="left: {{ [L.threshold * 100, 100]|min }}%"></b>{% endif %}</div>
          {% endif %}
          <div class="why">{% if L.held %}<b>Held:</b> above its fire point, but this layer only counts when RS or SPA also fires. {% endif %}{% if L.ran %}{{ L.explanation or L.about }}{% if L.score is not none and L.key != 'structural' %} · score {{ '%.3f'|format(L.score) }}{% if L.threshold is not none %}, fires above {{ '%.3f'|format(L.threshold) }}{% endif %}{% endif %}{% else %}{{ L.about }}{% endif %}</div>
        </div>
      {% endfor %}
      </div>
    </div>
    <div class="box"><h3><span>Analyst notes</span><span>{% if decision.by %}last by {{ decision.by }} · {{ (decision.at or '')[:16].replace('T',' ') }} UTC{% endif %}</span></h3>
      <div style="padding:.2rem 1rem 1rem"><textarea id="note" placeholder="Notes are saved with your name">{{ decision.note or '' }}</textarea></div></div>
  </section>

  <section class="pane" data-pane="visual" hidden>
    <div class="box"><h3><span>File anatomy</span><span>{{ '{:,}'.format(anatomy.size) }} bytes{% if anatomy.trailing %} · {{ '{:,}'.format(anatomy.trailing) }} after IEND{% endif %}</span></h3>
      <div class="anat-wrap">
        <div class="anat-bar" role="img" aria-label="Chunks of the PNG file in order, sized by bytes">
          <span class="seg sig" style="width:1%" title="PNG signature (8 bytes)"></span>
          {% for c in anatomy.chunks %}<span class="seg {{ c.kind }}" style="width:{{ '%.2f'|format(c.share) }}%" title="{{ c.type }}{% if c.count %} ×{{ c.count }}{% endif %} · {{ '{:,}'.format(c.length) }} bytes · {{ c.note }}"><i>{{ c.type if c.share > 4 else '' }}</i></span>{% endfor %}
          {% if anatomy.trailing %}<span class="seg trailing" style="width:{{ '%.2f'|format(anatomy.trailing_share) }}%" title="{{ '{:,}'.format(anatomy.trailing) }} bytes after IEND"><i>{{ 'hidden' if anatomy.trailing_share > 6 else '' }}</i></span>{% endif %}
        </div>
        <div class="legend"><span><b class="k critical"></b>Image data</span><span><b class="k standard"></b>Standard metadata</span>
          <span><b class="k vendor"></b>Known vendor chunk</span><span><b class="k suspicious"></b>Suspicious chunk</span><span><b class="k trailing"></b>After IEND</span></div>
        <div class="tablewrap"><table class="list"><thead><tr><th>Chunk</th><th>Offset</th><th>Size</th><th>What it is</th></tr></thead><tbody>
          {% for c in anatomy.chunks %}<tr class="{{ 'warn' if c.kind == 'suspicious' else '' }}"><td class="mono">{{ c.type }}{% if c.count %} ×{{ c.count }}{% endif %}</td><td class="mono">{{ c.offset }}</td>
            <td class="mono">{{ '{:,}'.format(c.length) }}</td><td>{{ c.note }}</td></tr>{% endfor %}
          {% if anatomy.trailing %}<tr class="warn"><td class="mono">(after IEND)</td><td class="mono">{{ anatomy.trailing_offset }}</td><td class="mono">{{ '{:,}'.format(anatomy.trailing) }}</td><td>Bytes no viewer shows: see the Payload tab</td></tr>{% endif %}
        </tbody></table></div>
      </div>
    </div>

    <div class="box"><h3><span>Bit-plane viewer</span><span>bit 0 = least significant</span></h3>
      <div class="planes">
        <figure><img src="/{{ image }}" alt="Original image"><figcaption>Original</figcaption></figure>
        <figure><img id="planeImg" src="/file/{{ a.sha256 }}/plane?c=0&amp;b=0" alt="Selected bit plane"><figcaption id="planeCap">{{ planes[0].channel if planes else '' }} · bit 0</figcaption></figure>
        <div class="plane-ctl">
          <div class="ctl-label">Channel</div>
          <div class="seg-btns" id="chBtns">{% for p in planes %}<button type="button" data-c="{{ p.index }}" class="{{ 'on' if loop.first else '' }}">{{ p.channel }}</button>{% endfor %}</div>
          <div class="ctl-label">Bit</div>
          <div class="seg-btns" id="bitBtns">{% for b in range(8) %}<button type="button" data-b="{{ b }}" class="{{ 'on' if b == 0 else '' }}">{{ b }}</button>{% endfor %}</div>
          <div class="ctl-label">Lowest-bit noise</div>
          {% for p in planes %}<div class="noise"><span>{{ p.channel }}</span><div class="nbar"><i style="width:{{ [[(p.neighbour_change - 0.3) / 0.2 * 100, 0]|max, 100]|min }}%"></i><b></b></div><span class="mono">{{ '%.3f'|format(p.neighbour_change) }}</span></div>{% endfor %}
          <p class="hint">In a natural photo the lowest bit still shows edges and shapes, and neighbouring pixels often agree (below 0.5). Data hidden there turns it into even noise, close to <b>0.500</b> (the end mark). Higher bits should look like the picture.</p>
        </div>
      </div>
    </div>

    <div class="box"><h3><span>Pixel-value pairs</span><span id="histInfo"></span></h3>
      <div class="hist"><canvas id="hist" height="170"></canvas>
        <p class="hint">Counts of each value 0–255. Overwriting lowest bits makes each pair (0/1, 2/3, …) even out, the pattern the chi-square test looks for. Pairs are drawn side by side in two shades.</p></div>
    </div>
  </section>

  <section class="pane" data-pane="payload" hidden>
    {% if payloads %}{% for p in payloads %}
    <div class="box payload {{ 'flagged' if p.flagged else '' }}">
      <h3><span>{{ p.source }}{% if p.flagged %} <em class="pf">flagged</em>{% endif %}</span><span>{% if p.offset is not none %}offset {{ p.offset }} · {% endif %}{{ '{:,}'.format(p.size) }} bytes</span></h3>
      <div class="pl-body">
        <div class="pl-id">
          <div class="pl-type">{{ p.identity.description }}</div>
          <p>{{ p.identity.meaning }}</p>
          {% if p.note %}<p class="hint">{{ p.note }}</p>{% endif %}
          <div class="ent"><span>Entropy</span><div class="ebar"><i style="width:{{ p.identity.entropy / 8 * 100 }}%;background-size:{{ 800 / [p.identity.entropy, 0.1]|max }}% 100%"></i></div><span class="mono">{{ p.identity.entropy }} / 8 bits per byte</span></div>
          {% if p.identity.contents %}<div class="ctl-label">Files inside</div><ul class="files">{% for f in p.identity.contents %}<li class="mono">{{ f }}</li>{% endfor %}</ul>{% endif %}
          {% if p.identity.decoded %}<div class="ctl-label">After base64 decoding</div><p><b>{{ p.identity.decoded.description }}</b>, {{ '{:,}'.format(p.identity.decoded.size) }} bytes, entropy {{ p.identity.decoded.entropy }}. {{ p.identity.decoded.meaning }}</p>{% endif %}
          {% if p.identity.text and p.identity.type == 'text' %}<div class="ctl-label">Text</div><pre class="txt">{{ p.identity.text }}</pre>{% endif %}
          <a class="btn" href="/file/{{ a.sha256 }}/payload/{{ p.id }}.bin">Download bytes</a>
        </div>
        <details class="hexd" open><summary>Hex view (first {{ [p.size, 256]|min }} bytes)</summary>
          <pre class="hex">{% for r in p.hex %}<span class="o">{{ r.offset }}</span>  {{ '%-47s'|format(r.hex) }}  <span class="a">{{ r.ascii }}</span>
{% endfor %}</pre></details>
      </div>
    </div>
    {% endfor %}{% else %}<div class="box"><div class="empty">No payload-carrying regions in this file.</div></div>{% endif %}
    <p class="hint">Downloads are recorded in the audit log. Open carved files in an isolated environment: they may be malicious.</p>
  </section>

  <section class="pane" data-pane="limits" hidden>
    <div class="box"><h3><span>Detection limits for this image</span><span>how little hidden data would be caught here?</span></h3>
      <div class="lim">
        <p class="lead">Benchmarks give averages. This test uses <b>this file</b> as the cover: it hides random data at rising rates with two common
          techniques, runs every pixel layer on each copy and plots the fused suspicion. The point where a line crosses <b>Medium</b> is the smallest
          payload the tool would flag in an image like this one. Run it on an image you believe is clean; one that already hides data starts high.</p>
        <button class="btn" id="limRun" type="button">Run the test (a few seconds)</button>
        <div id="limOut" hidden>
          <svg id="limChart" viewBox="0 0 760 300" class="limchart" role="img" aria-label="Suspicion against embedding rate"></svg>
          <div class="limsum" id="limSum"></div>
          <p class="hint">Rate is bits hidden per colour value. 0.1 means one value in ten carries a bit. Bytes assume this image's size.
            LSB matching changes values by ±1 instead of overwriting the bit, which removes the pairs fingerprint that chi-square, RS and SPA rely on:
            it is the known blind spot of classical steganalysis (docs/accuracy.md), and why Layer 3 exists.</p>
        </div>
      </div>
    </div>
  </section>

  <section class="pane" data-pane="details" hidden>
    <div class="box"><h3><span>Basic properties</span></h3><table class="kv">
      <tr><th>MD5</th><td class="mono">{{ hashes.md5 }}</td></tr>
      <tr><th>SHA-1</th><td class="mono">{{ hashes.sha1 }}</td></tr>
      <tr><th>SHA-256</th><td class="mono">{{ a.sha256 }}</td></tr>
      <tr><th>File type</th><td>PNG image</td></tr>
      <tr><th>File size</th><td>{{ '{:,}'.format(a.size_bytes) }} bytes</td></tr>
      <tr><th>Dimensions</th><td>{{ a.width }} × {{ a.height }} px</td></tr>
      <tr><th>Artifact ID</th><td class="mono">{{ a.artifact_id }}</td></tr>
    </table></div>
    <div class="box"><h3><span>PNG structure</span></h3><table class="kv">
      <tr><th>Validation</th><td>{{ a.status }}</td></tr>
      <tr><th>Chunks</th><td class="mono">{{ (v.chunk_types or [])|join(', ') }}</td></tr>
      <tr><th>Bytes after IEND</th><td>{{ v.trailing_bytes if v.trailing_bytes is not none else '—' }}</td></tr>
      <tr><th>CRC errors</th><td>{{ v.crc_errors if v.crc_errors is not none else '—' }}</td></tr>
    </table></div>
    <div class="box"><h3><span>Provenance</span></h3><table class="kv">
      <tr><th>Found by</th><td>{{ a.discovered_by or '—' }}{% if a.also_found_by %} (also {{ a.also_found_by|join(', ') }}){% endif %}</td></tr>
      <tr><th>Protocol</th><td>{{ a.protocol or '—' }}</td></tr>
      {% if a.stream_conflicts is not none %}<tr><th>Overlap conflicts</th><td>{{ a.stream_conflicts }} ({{ a.overlap_policy or 'first' }} copy kept)</td></tr>{% endif %}
      <tr><th>Source → destination</th><td class="mono">{{ a.src or '—' }} → {{ a.dst or '—' }}</td></tr>
      {% if a.source_path %}<tr><th>Location on disk</th><td class="mono">{{ a.source_path }}</td></tr>{% endif %}
      {% if a.capture %}<tr><th>Capture file</th><td>{{ a.capture }}</td></tr>{% endif %}
      {% if a.uri %}<tr><th>URI</th><td class="mono">{{ a.uri }}</td></tr>{% endif %}
      <tr><th>{{ 'Last modified' if a.source_path else 'First seen' }} (UTC)</th><td>{{ a.first_seen or '—' }}</td></tr>
      <tr><th>Working copy</th><td class="mono">{{ image }}</td></tr>
    </table></div>
    {% if a.copies %}<div class="box" id="identicalCopies"><h3><span>Identical copies ({{ a.copies|length }})</span></h3>
      <p style="padding:0 1rem">Same SHA-256, carved again from the same capture: analysed once, the result above applies to every copy.</p>
      <table class="list"><thead><tr><th>Artifact</th><th>Protocol</th><th>Source → destination</th><th>Stream</th><th>File / URI</th><th>First seen (UTC)</th></tr></thead><tbody>
      {% for c in a.copies %}<tr><td class="mono">{{ c.artifact_id }} <small>identical to {{ a.artifact_id }}</small></td><td>{{ c.protocol or '—' }}</td>
        <td class="mono">{{ c.src or '—' }} → {{ c.dst or '—' }}</td><td>{{ c.stream_id if c.stream_id is not none else '—' }}</td>
        <td class="mono">{{ c.uri or c.filename or '—' }}</td><td>{{ c.first_seen or '—' }}</td></tr>{% endfor %}
      </tbody></table></div>{% endif %}
    <div class="box"><h3><span>Preview</span></h3><div style="padding:1rem"><img class="thumb" src="/{{ image }}" alt="Scanned image" style="max-height:360px"></div></div>
  </section>

  <section class="pane" data-pane="relations" hidden>
    <div class="box"><h3><span>{{ relation_title }}</span></h3>
    {% if related %}<table class="list"><thead><tr><th>File</th><th>Layers</th><th>Tier</th><th>SHA-256</th></tr></thead><tbody>
      {% for r in related %}<tr><td><a href="/file/{{ r.sha256 }}">{{ r.filename }}</a></td><td>{{ r.fired }}/{{ r.ran }}</td>
        <td><span class="pill {{ r.tier }}">{{ r.tier|upper }}</span></td><td class="mono muted">{{ r.sha256[:24] }}…</td></tr>{% endfor %}
    </tbody></table>{% else %}<div class="empty">No other files from the same source.</div>{% endif %}</div>
  </section>

  <section class="pane" data-pane="history" hidden>
    <div class="box"><h3><span>Chain of custody</span><span>from audit.jsonl</span></h3>
    {% if history %}<table class="list"><thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Details</th></tr></thead><tbody>
      {% for h in history %}<tr><td class="mono">{{ (h.time or '').replace('T',' ').replace('+00:00','') }}</td><td>{{ h.user or '—' }}</td>
        <td>{{ (h.action or '').replace('_',' ') }}</td><td class="muted">{{ h.summary }}</td></tr>{% endfor %}
    </tbody></table>{% else %}<div class="empty">No audit entries for this file yet.</div>{% endif %}</div>
  </section>
</main>
""" + _FOOTER + r"""

<script>
(function () {
  var ID = {{ a.artifact_id|tojson }}, SHA = {{ a.sha256|tojson }};
  var tabs = Array.prototype.slice.call(document.querySelectorAll('.tabbar button'));
  function show(name) {
    tabs.forEach(function (x) { x.classList.toggle('on', x.dataset.tab === name); });
    document.querySelectorAll('[data-pane]').forEach(function (p) { p.hidden = p.dataset.pane !== name; });
  }
  tabs.forEach(function (t) { t.addEventListener('click', function () { show(t.dataset.tab); history.replaceState(null, '', '#' + t.dataset.tab); }); });
  if (location.hash && document.querySelector('[data-pane="' + location.hash.slice(1) + '"]')) show(location.hash.slice(1));

// ---- Limits tab: embed at rising rates into this image and plot suspicion
  var lr = document.getElementById('limRun');
  if (lr) lr.addEventListener('click', function () {
    lr.disabled = true; lr.textContent = 'Running…';
    fetch('/file/' + SHA + '/limits').then(function (r) { return r.json(); }).then(function (d) {
      var svg = document.getElementById('limChart'), L = 56, R = 740, T = 16, B = 260, n = d.rates.length;
      function X(i) { return L + i * (R - L) / (n - 1); } function Y(v) { return B - v * (B - T); }
      var h = '';
      [0, 0.25, 0.5, 0.75, 1].forEach(function (v) { h += '<line class="gl" x1="' + L + '" x2="' + R + '" y1="' + Y(v) + '" y2="' + Y(v) + '"/><text x="' + (L - 8) + '" y="' + (Y(v) + 4) + '" text-anchor="end">' + v.toFixed(2) + '</text>'; });
      h += '<line class="th-h" x1="' + L + '" x2="' + R + '" y1="' + Y(d.tiers.high) + '" y2="' + Y(d.tiers.high) + '"/><text x="' + R + '" y="' + (Y(d.tiers.high) - 6) + '" text-anchor="end">High 0.70</text>';
      h += '<line class="th-m" x1="' + L + '" x2="' + R + '" y1="' + Y(d.tiers.medium) + '" y2="' + Y(d.tiers.medium) + '"/><text x="' + R + '" y="' + (Y(d.tiers.medium) - 6) + '" text-anchor="end">Medium 0.40</text>';
      d.rates.forEach(function (r, i) { h += '<text x="' + X(i) + '" y="' + (B + 20) + '" text-anchor="middle">' + r + '</text>'; });
      h += '<text x="' + ((L + R) / 2) + '" y="' + (B + 38) + '" text-anchor="middle">hidden bits per colour value</text>';
      h += '<line class="ax" x1="' + L + '" x2="' + R + '" y1="' + B + '" y2="' + B + '"/>';
      var sum = '';
      d.series.forEach(function (s, k) {
        var pts = s.points.map(function (p, i) { return X(i) + ',' + Y(p.suspicion); }).join(' ');
        h += '<polyline class="ln s' + k + '" points="' + pts + '"/>';
        s.points.forEach(function (p, i) { h += '<circle class="pt' + k + '" cx="' + X(i) + '" cy="' + Y(p.suspicion) + '" r="4"><title>' + s.label + ' at ' + p.rate + ': ' + p.suspicion.toFixed(2) + ' ' + p.tier.toUpperCase() + ' (' + p.bytes.toLocaleString() + ' bytes; fired: ' + (p.fired.join(', ') || 'none') + ')</title></circle>'; });
        sum += '<div><b><i class="sw" style="background:var(' + (k ? '--text-2' : '--accent') + ')"></i>' + s.label + '</b>' +
          (s.floor === null ? 'Not flagged even at ' + d.rates[n - 1] + ' bits per value (' + s.points[n - 1].bytes.toLocaleString() + ' bytes). A blind spot for this image.'
            : 'Flagged from <b style="display:inline">' + s.floor + '</b> bits per value, about ' + s.floor_bytes.toLocaleString() + ' bytes hidden in this image.') + '</div>';
      });
      sum += '<div><b>This image as it is</b>Suspicion ' + d.base.suspicion.toFixed(2) + ' (' + d.base.tier + '). Room for up to ' + d.capacity_bytes.toLocaleString() + ' bytes at 1 bit per value.' + (d.ml ? '' : ' The ML layer was not loaded.') + '</div>';
      svg.innerHTML = h; document.getElementById('limSum').innerHTML = sum;
      document.getElementById('limOut').hidden = false; lr.textContent = 'Run again'; lr.disabled = false;
    }).catch(function () { lr.textContent = 'Test failed: try again'; lr.disabled = false; });
  });
  // ---- Visual tab: bit planes and histogram
  var cSel = 0, bSel = 0, chNames = {{ planes|map(attribute='channel')|list|tojson }};
  var pimg = document.getElementById('planeImg');
  function plane() {
    if (!pimg) return;
    pimg.src = '/file/' + SHA + '/plane?c=' + cSel + '&b=' + bSel;
    document.getElementById('planeCap').textContent = (chNames[cSel] || '') + ' · bit ' + bSel + (bSel === 0 ? ' (least significant)' : '');
  }
  function pick(groupId, attr, fn) {
    document.querySelectorAll('#' + groupId + ' button').forEach(function (b) {
      b.addEventListener('click', function () {
        document.querySelectorAll('#' + groupId + ' button').forEach(function (x) { x.classList.toggle('on', x === b); });
        fn(+b.getAttribute(attr)); plane(); if (groupId === 'chBtns') hist();
      });
    });
  }
  pick('chBtns', 'data-c', function (v) { cSel = v; });
  pick('bitBtns', 'data-b', function (v) { bSel = v; });
  var drawn = false;
  function hist() {
    var cv = document.getElementById('hist'); if (!cv) return;
    fetch('/file/' + SHA + '/histogram?c=' + cSel).then(function (r) { return r.json(); }).then(function (h) {
      var dpr = window.devicePixelRatio || 1, W = cv.clientWidth, H = 170;
      cv.width = W * dpr; cv.height = H * dpr; var g = cv.getContext('2d'); g.scale(dpr, dpr); g.clearRect(0, 0, W, H);
      var cs = getComputedStyle(document.documentElement), acc = cs.getPropertyValue('--accent').trim(), acc2 = cs.getPropertyValue('--accent-2').trim(),
          grid = cs.getPropertyValue('--border').trim(), mut = cs.getPropertyValue('--muted').trim();
      var max = Math.max.apply(null, h.counts) || 1, bw = (W - 30) / 256;
      g.strokeStyle = grid; g.lineWidth = 1; [0.25, 0.5, 0.75, 1].forEach(function (f) { var y = H - 18 - f * (H - 28); g.beginPath(); g.moveTo(26, y); g.lineTo(W, y); g.stroke(); });
      h.counts.forEach(function (v, i) { var bh = v / max * (H - 28); g.fillStyle = acc; g.globalAlpha = i % 2 ? 0.45 : 1; g.fillRect(28 + i * bw, H - 18 - bh, Math.max(1, bw - 0.2), bh); }); g.globalAlpha = 1;
      g.fillStyle = mut; g.font = '11px Inter, sans-serif'; [0, 64, 128, 192, 255].forEach(function (v) { g.textAlign = v === 255 ? 'right' : 'left'; g.fillText(v, v === 255 ? W : 26 + v * bw, H - 4); });
      document.getElementById('histInfo').textContent = h.channel + ' · pair imbalance ' + h.pair_imbalance.toFixed(3);
    });
  }
  tabs.forEach(function (t) { t.addEventListener('click', function () { if (t.dataset.tab === 'visual' && !drawn) { drawn = true; hist(); } }); });
  if (location.hash === '#visual') { drawn = true; hist(); }
  var current = {{ decision.decision|default('', true)|tojson }}, note = document.getElementById('note');
  function save(decision, reload) {
    return fetch('/api/decision', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: ID, decision: decision, note: note.value, note_only: !reload }) })
      .then(function (r) { if (r.status === 401) location.href = '/login'; else if (reload) location.reload(); });
  }
  document.querySelectorAll('[data-decide]').forEach(function (b) {
    b.addEventListener('click', function () { save(current === b.dataset.decide ? '' : b.dataset.decide, true); });
  });
  var timer = null;
  note.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { save(current, false); }, 600); });
  var rs = document.getElementById('rescan');
  if (rs) rs.addEventListener('click', function () {
    rs.disabled = true; rs.textContent = 'Scanning…';
    fetch('/api/rescan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: ID, scan_type: rs.dataset.type }) })
      .then(function (r) { return r.json(); }).then(function (j) { if (j.error) { rs.textContent = j.error; } else location.reload(); });
  });
})();
</script>
</body></html>
"""

NOT_FOUND = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Search</title>""" + THEME_HEAD + """<style>""" + _BASE_CSS + r"""
.wrap { max-width:900px; margin:0 auto; padding:2.5rem 1.25rem; }
h1 { font-size:1.3rem; margin:0 0 .4rem; } .row { display:grid; grid-template-columns:1fr auto auto; gap:1rem; padding:.7rem 1rem;
  border:1px solid var(--border); border-radius:8px; margin-bottom:.45rem; background:var(--surface); color:var(--text); }
.row:hover { border-color:var(--border-2); text-decoration:none; }
.row small { display:block; color:var(--muted); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.75rem; }
.pill { font-size:.7rem; font-weight:700; padding:.12rem .5rem; border-radius:999px; align-self:center; }
.pill.high { background:rgb(var(--high-rgb) / .14); color:var(--high-text); } .pill.medium { background:rgb(var(--med-rgb) / .14); color:var(--med-text); }
.pill.low { background:rgb(var(--low-rgb) / .12); color:var(--low-text); } .ratio { align-self:center; color:var(--muted); font-size:.8rem; }
.empty { text-align:center; padding:3rem 1rem; color:var(--muted); border:1px dashed var(--border-2); border-radius:12px; }
</style></head><body>
""" + _TOPBAR + r"""
<main class="wrap">
  {% if results %}<h1>{{ results|length }} result{{ '' if results|length == 1 else 's' }} for “{{ q }}”</h1><p class="muted" style="margin-top:0">Matched by hash, artifact ID or file name.</p>
    {% for r in results %}<a class="row" href="/file/{{ r.sha256 }}"><span>{{ r.filename }}<small>{{ r.sha256 }}</small></span>
      <span class="ratio">{{ r.fired }}/{{ r.ran }} layers</span><span class="pill {{ r.tier }}">{{ r.tier|upper }}</span></a>{% endfor %}
  {% else %}<div class="empty"><h1 style="color:var(--text)">No matches{% if q %} for “{{ q }}”{% endif %}</h1>
    <p>Nothing scanned in this session matches. <a href="/">Scan a file</a> to create its report.</p></div>{% endif %}
</main>""" + _FOOTER + r"""</body></html>
"""


CASE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Case report</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:980px; margin:0 auto; padding:2rem 1.25rem 0; }
.doc { background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:2.2rem 2.4rem; }
.dochead { display:flex; justify-content:space-between; gap:1.5rem; align-items:flex-start; border-bottom:2px solid var(--text); padding-bottom:1.1rem; margin-bottom:1.4rem; }
.dochead .t { display:flex; gap:.9rem; align-items:center; }
.dochead h1 { margin:0; font-size:1.55rem; letter-spacing:.01em; } .dochead .sub { color:var(--muted); font-size:.85rem; margin-top:.2rem; }
.class { font-size:.68rem; font-weight:800; letter-spacing:.14em; text-transform:uppercase; border:1.5px solid var(--high); color:var(--high-text);
         padding:.3rem .6rem; border-radius:4px; white-space:nowrap; }
.meta { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.6rem 1.2rem; font-size:.84rem; margin-bottom:1.6rem; }
.meta dt { font-size:.68rem; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); } .meta dd { margin:.1rem 0 0; font-weight:600; word-break:break-word; }
h2 { font-size:.78rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); margin:2rem 0 .8rem; padding-bottom:.4rem; border-bottom:1px solid var(--border); }
.kpis { display:grid; grid-template-columns:repeat(6,minmax(0,1fr)); gap:.6rem; }
.kpi { border:1px solid var(--border); border-radius:10px; padding:.75rem .8rem; } .kpi b { display:block; font-size:1.5rem; line-height:1.1; }
.kpi span { font-size:.72rem; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; }
.kpi.high b { color:var(--high-text); } .kpi.med b { color:var(--med); }
.exec { font-size:.95rem; line-height:1.6; color:var(--text-2); }
.finding { display:grid; grid-template-columns:120px minmax(0,1fr); gap:1.2rem; border:1px solid var(--border); border-left:4px solid var(--low);
           border-radius:10px; padding:1rem 1.1rem; margin-bottom:.9rem; break-inside:avoid; }
.finding.high { border-left-color:var(--high); } .finding.medium { border-left-color:var(--med); }
.finding img { width:120px; height:120px; object-fit:cover; border-radius:8px; border:1px solid var(--border); }
.fh { display:flex; justify-content:space-between; gap:1rem; align-items:baseline; }
.fh b { font-size:1rem; } .fh .tier { font-size:.7rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; }
.tier.high { color:var(--high-text); } .tier.medium { color:var(--med); } .tier.low { color:var(--muted); }
.finding p { margin:.3rem 0 .5rem; font-size:.88rem; color:var(--text-2); }
.kv { display:grid; grid-template-columns:110px minmax(0,1fr); gap:.2rem .8rem; font-size:.8rem; }
.kv dt { color:var(--muted); } .kv dd { margin:0; word-break:break-all; }
.chips { display:flex; flex-wrap:wrap; gap:.35rem; } .chip2 { font-size:.72rem; border:1px solid var(--border-2); border-radius:999px; padding:.1rem .5rem; }
.chip2.ttp { border-color:rgb(var(--accent-rgb) / .5); color:var(--accent); font-weight:600; }
.dec { font-weight:700; } .dec.escalated { color:var(--high-text); } .dec.dismissed { color:var(--low); }
table.trail { width:100%; border-collapse:collapse; font-size:.78rem; }
table.trail th, table.trail td { text-align:left; padding:.4rem .6rem; border-bottom:1px solid var(--border); vertical-align:top; }
table.trail th { color:var(--muted); font-size:.68rem; letter-spacing:.07em; text-transform:uppercase; }
.chain { display:flex; gap:.8rem; align-items:flex-start; border:1px solid var(--border); border-radius:10px; padding:.8rem 1rem; margin-bottom:.9rem; font-size:.85rem; line-height:1.5; }
.chain svg { width:26px; height:26px; flex:none; } .chain.ok { border-color:rgb(var(--low-rgb) / .5); } .chain.ok svg { color:var(--low); }
.chain.bad { border-color:var(--high); background:rgb(var(--high-rgb) / .06); } .chain.bad svg { color:var(--high); }
.chain.warn { border-color:var(--med); } .chain.warn svg { color:var(--med); }
.chain .head { font-size:.72rem; color:var(--muted); margin-top:.25rem; word-break:break-all; }
.sign { display:grid; grid-template-columns:1fr 1fr; gap:2.5rem; margin-top:2.4rem; }
.sign div { border-top:1px solid var(--text); padding-top:.4rem; font-size:.78rem; color:var(--muted); }
.toolbar { display:flex; justify-content:space-between; align-items:center; gap:1rem; margin-bottom:1rem; flex-wrap:wrap; }
.toolbar p { margin:0; color:var(--muted); font-size:.86rem; }
.none { color:var(--muted); font-size:.9rem; padding:1rem 0; }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
@media (max-width:760px) { .meta { grid-template-columns:1fr 1fr; } .kpis { grid-template-columns:repeat(3,1fr); } .finding { grid-template-columns:1fr; } .doc { padding:1.3rem; } }
@media print {
  :root { color-scheme:light; }
  .topbar, .site-footer, .toolbar { display:none !important; }
  body { background:#fff !important; color:#000 !important; }
  .wrap { max-width:none; padding:0; } .doc { border:0; padding:0; border-radius:0; }
  a { color:inherit; text-decoration:none; }
  .finding, .kpi { break-inside:avoid; } h2 { break-after:avoid; }
  @page { margin:16mm 14mm; }
}
</style></head><body>
""" + _TOPBAR + """
<main class="wrap">
  <div class="toolbar"><p>A summary of this session for the case file. It records what was found, what was decided, and by whom.</p>
    <button class="btn" type="button" data-print>Print or save as PDF</button></div>
  <article class="doc">
    <header class="dochead">
      <div class="t">{{ logo|safe }}<div><h1>Steganalysis case report</h1><div class="sub">NetSteg-Triage v{{ version }} · {{ describe }}</div></div></div>
      <span class="class">Evidence · handle per policy</span>
    </header>
    <dl class="meta">
      <div><dt>Generated</dt><dd>{{ generated.replace('T', ' ')[:16] }} UTC</dd></div>
      <div><dt>Prepared by</dt><dd>{{ prepared_by or 'not signed in' }}</dd></div>
      <div><dt>Analysts on record</dt><dd>{{ analysts|join(', ') if analysts else '—' }}</dd></div>
      <div><dt>Evidence sources</dt><dd>{{ sources|join(', ') if sources else '—' }}</dd></div>
    </dl>

    <h2>1 · Summary</h2>
    <div class="kpis">
      <div class="kpi"><b>{{ counts.total }}</b><span>Files</span></div>
      <div class="kpi high"><b>{{ counts.high }}</b><span>High</span></div>
      <div class="kpi med"><b>{{ counts.medium }}</b><span>Medium</span></div>
      <div class="kpi"><b>{{ counts.low }}</b><span>Low</span></div>
      <div class="kpi high"><b>{{ counts.escalated }}</b><span>Escalated</span></div>
      <div class="kpi"><b>{{ counts.dismissed }}</b><span>Dismissed</span></div>
    </div>
    <p class="exec">{% if counts.total == 0 %}No files have been scanned in this session yet.{% else %}
      {{ counts.total }} file{{ '' if counts.total == 1 else 's' }} {{ 'was' if counts.total == 1 else 'were' }} analysed with structural, statistical and machine-learning steganalysis.
      {% if counts.high or counts.medium %}{{ counts.high }} reached High suspicion and {{ counts.medium }} Medium; {{ files|length }} file{{ '' if files|length == 1 else 's' }} are listed below with the reasons.
      {% else %}None reached Medium or High suspicion.{% endif %}
      {% if counts.escalated %}Analysts escalated {{ counts.escalated }} for follow-up.{% endif %}
      Scores are triage signals, not proof: every High finding should be confirmed by extracting and examining the hidden data.{% endif %}</p>

    <h2>2 · Findings</h2>
    {% for f in files %}
    <section class="finding {{ f.t.tier }}">
      <a href="/file/{{ f.a.sha256 }}"><img src="/{{ f.image }}" alt=""></a>
      <div>
        <div class="fh"><b>#{{ f.t.rank }} · {{ f.a.filename or f.a.artifact_id }}</b><span class="tier {{ f.t.tier }}">{{ f.t.tier }} · {{ '%.2f'|format(f.t.suspicion or 0) }}</span></div>
        <p><b>{{ f.verdict.headline }}</b> {{ f.verdict.summary }}</p>
        <dl class="kv">
          <dt>Artifact</dt><dd class="mono">{{ f.a.artifact_id }}</dd>
          <dt>SHA-256</dt><dd class="mono">{{ f.a.sha256 }}</dd>
          <dt>MD5</dt><dd class="mono">{{ f.hashes.md5 }}</dd>
          {% if f.a.src or f.a.dst %}<dt>Flow</dt><dd>{{ f.a.protocol|upper }} {{ f.a.src }}{% if f.a.dst %} → {{ f.a.dst }}{% endif %}</dd>{% endif %}
          {% if f.techniques %}<dt>Technique</dt><dd>{{ f.techniques|join('; ') }}</dd>{% endif %}
          {% if f.verdict.attack %}<dt>ATT&amp;CK</dt><dd class="chips">{% for t in f.verdict.attack %}<span class="chip2 ttp">{{ t.id }} {{ t.name }}</span>{% endfor %}</dd>{% endif %}
          {% if f.n_payloads %}<dt>Payload</dt><dd>{{ f.n_payloads }} carved region{{ '' if f.n_payloads == 1 else 's' }} flagged (see the file's Payload tab)</dd>{% endif %}
          <dt>Decision</dt><dd>{% if f.decision.decision %}<span class="dec {{ f.decision.decision }}">{{ f.decision.decision|capitalize }}</span>{% if f.decision.by %} by {{ f.decision.by }}{% endif %}{% if f.decision.at %}, {{ f.decision.at.replace('T', ' ')[:16] }}{% endif %}{% if f.decision.note %} · “{{ f.decision.note }}”{% endif %}{% else %}Not yet reviewed{% endif %}</dd>
        </dl>
      </div>
    </section>
    {% else %}<div class="none">No Medium or High findings, and no analyst decisions yet.</div>{% endfor %}

    <h2>3 · Method</h2>
    <p class="exec">Each image passes up to three layers: <b>structural</b> checks of the PNG file (data after the end marker, unknown or oversized chunks),
      <b>statistical</b> tests of the lowest bits (chi-square, RS analysis, sample-pair analysis) and a <b>machine-learning</b> model of pixel noise.
      Every layer's threshold is set so it fires on about 1% of clean images. Scores are combined with a noisy-OR; chi-square and the model only count when RS or SPA agree.
      Images carved from network traffic keep their source, destination and protocol for chain of custody.</p>

    <h2>4 · Audit trail{% if trail_total > trail|length %} (last {{ trail|length }} of {{ trail_total }}){% endif %}</h2>
    <div class="chain {{ 'ok' if chain.ok else 'warn' if chain.status == 'unkeyed' else 'bad' }}" id="auditChain">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{% if chain.ok %}<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>{% else %}<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M12 8v5M12 16.5v.01"/>{% endif %}</svg>
      <div>{% if chain.ok %}<b>Audit chain intact.</b> {{ chain.chained }} entr{{ 'y' if chain.chained == 1 else 'ies' }} verified: each one carries a keyed hash (HMAC-SHA256) of the one before, made with a key kept outside the case folder, so editing, deleting or reordering any entry breaks the chain.{% if chain.unkeyed %} The first {{ chain.unkeyed }} were written before keyed chaining and are protected by the keyed entries after them.{% endif %}{% if chain.legacy %} {{ chain.legacy }} older entr{{ 'y' if chain.legacy == 1 else 'ies' }} predate chaining.{% endif %}
        {% elif chain.status == 'unkeyed' %}<b>Older unkeyed chain.</b> {{ chain.chained }} entr{{ 'y' if chain.chained == 1 else 'ies' }} link up, but they were written before keyed chaining: anyone who could edit the case folder could have rebuilt this chain.
        {% else %}<b>Audit chain broken at entry {{ chain.broken_at }}:</b> {{ chain.reason }}. Entries from that one on cannot be trusted; preserve audit.jsonl as found and report it.{% endif %}
        {% if chain.head and chain.status != 'broken' and chain.chained %}<div class="mono head">Chain head (copy into your case notes, off this computer) {{ chain.head }}</div>
        <div class="head">Check it later with <code>netsteg audit verify &lt;case folder&gt; --anchor &lt;chain head&gt;</code>: the chain must still contain it.</div>{% endif %}</div>
    </div>
    {% if trail %}<table class="trail"><thead><tr><th>Time (UTC)</th><th>Analyst</th><th>Action</th><th>Detail</th></tr></thead><tbody>
      {% for r in trail %}<tr><td class="mono">{{ (r.time or '').replace('T', ' ')[:19] }}</td><td>{{ r.user or '—' }}</td><td>{{ r.action|replace('_', ' ') }}</td>
        <td>{% for k, v in r.items() if k not in ('time', 'user', 'action', 'prev', 'hash', 'mac', 'kid') %}{{ k }}: {{ v }}{% if not loop.last %} · {% endif %}{% endfor %}</td></tr>{% endfor %}
    </tbody></table>{% else %}<div class="none">No audit entries yet (sign-in is off, or nothing has been done).</div>{% endif %}

    <div class="sign"><div>Analyst signature and date</div><div>Reviewer signature and date</div></div>
  </article>
</main>
""" + _FOOTER + """
</body></html>"""

NETWORK = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Network</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:1180px; margin:0 auto; padding:2rem 1.25rem 0; }
.ph h1 { margin:0 0 .3rem; font-size:1.5rem; } .ph p { margin:0 0 1.3rem; color:var(--muted); max-width:760px; line-height:1.5; }
.stats { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.8rem; margin-bottom:1rem; }
.st { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:.9rem 1rem; }
.st b { font-size:1.6rem; display:block; line-height:1.1; } .st span { font-size:.78rem; color:var(--muted); }
.st.hot { border-color:rgb(var(--high-rgb) / .5); } .st.hot b { color:var(--high-text); }
.box { background:var(--surface); border:1px solid var(--border); border-radius:12px; overflow:hidden; margin-bottom:1rem; }
.box h3 { margin:0; padding:.75rem 1rem; font-size:.75rem; letter-spacing:.08em; text-transform:uppercase; color:var(--muted);
          background:var(--surface-2); border-bottom:1px solid var(--border); display:flex; justify-content:space-between; gap:1rem; }
svg.map { width:100%; height:auto; display:block; }
.zone { fill:rgb(var(--accent-rgb) / .05); stroke:var(--border-2); stroke-dasharray:4 4; }
.zone.out { fill:rgb(var(--shadow-rgb) / .03); }
.zl { font-size:11px; letter-spacing:.12em; fill:var(--muted); font-weight:700; }
.perim { stroke:var(--border-3); stroke-width:2; stroke-dasharray:2 6; }
.edge { fill:none; stroke-linecap:round; cursor:pointer; opacity:.85; transition:opacity .15s; }
.edge.low { stroke:var(--border-3); } .edge.medium { stroke:var(--med); } .edge.high { stroke:var(--high); }
.edge.flow { stroke-dasharray:10 8; animation:flow 1.1s linear infinite; }
@keyframes flow { to { stroke-dashoffset:-18; } }
@media (prefers-reduced-motion: reduce) { .edge.flow { animation:none; } }
svg.map.focus .edge:not(.on) { opacity:.12; } svg.map.focus .elabel:not(.on) { opacity:.15; }
.elabel rect { fill:var(--surface); stroke:var(--border-2); } .elabel text { font-size:11px; fill:var(--text-2); font-weight:600; }
.elabel.high rect { stroke:var(--high); } .elabel.high text { fill:var(--high-text); }
.elabel { cursor:pointer; }
.node circle { fill:var(--surface); stroke:var(--border-3); stroke-width:2; }
.node.flag circle { stroke:var(--high); stroke-width:3; }
.node text { font-size:12px; fill:var(--text); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
.node .sub { font-size:10.5px; fill:var(--muted); font-family:Inter,sans-serif; }
.node text { paint-order:stroke; stroke:var(--surface); stroke-width:5px; stroke-linejoin:round; }
.node path { stroke:var(--text-2); fill:none; stroke-width:1.6; }
.legend { display:flex; gap:1.2rem; flex-wrap:wrap; padding:.7rem 1rem; border-top:1px solid var(--border); font-size:.78rem; color:var(--muted); }
.legend i { display:inline-block; width:22px; height:4px; border-radius:2px; vertical-align:middle; margin-right:.4rem; }
table.list { width:100%; border-collapse:collapse; font-size:.86rem; }
table.list th, table.list td { text-align:left; padding:.55rem 1rem; border-bottom:1px solid var(--border); vertical-align:middle; }
table.list th { font-size:.7rem; letter-spacing:.07em; text-transform:uppercase; color:var(--muted); }
table.list tr.hide { display:none; } table.list img { width:34px; height:34px; object-fit:cover; border-radius:6px; border:1px solid var(--border); vertical-align:middle; }
.dir { font-size:.7rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase; padding:.12rem .45rem; border-radius:999px; background:var(--chip); color:var(--text-2); }
.dir.out { background:rgb(var(--high-rgb) / .12); color:var(--high-text); }
.tier { font-size:.7rem; font-weight:800; letter-spacing:.06em; text-transform:uppercase; } .tier.high { color:var(--high-text); } .tier.medium { color:var(--med); } .tier.low { color:var(--low); }
.empty { padding:2.2rem 1rem; text-align:center; color:var(--muted); }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.82rem; }
#clear { font:inherit; font-size:.72rem; letter-spacing:.06em; text-transform:uppercase; border:0; background:none; color:var(--accent); cursor:pointer; padding:0; }
@media (max-width:760px) { .stats { grid-template-columns:1fr 1fr; } }
</style></head><body>
""" + _TOPBAR + """
<main class="wrap">
  <div class="ph"><h1>Network view</h1>
    <p>Every image carved from captured traffic, drawn as a flow between hosts. Your network (RFC 1918 addresses) is on the left, the outside world on the right.
      A flagged image crossing the perimeter <b>outwards</b> is the classic exfiltration pattern; inwards, it can carry commands or tools.</p></div>
  {% if edges %}
  <div class="stats">
    <div class="st"><b>{{ n_images }}</b><span>images in {{ edges|length }} flows</span></div>
    <div class="st"><b>{{ n_inside }} · {{ n_outside }}</b><span>hosts inside · outside</span></div>
    <div class="st {{ 'hot' if exfil else '' }}"><b>{{ exfil }}</b><span>flagged images leaving the network</span></div>
    <div class="st"><b>{{ infil }}{% if lateral %} · {{ lateral }}{% endif %}</b><span>flagged coming in{% if lateral %} · moving internally{% endif %}</span></div>
  </div>
  <div class="box"><h3><span>Flow map</span><span>click a flow to filter the list</span></h3>
    <svg class="map" id="map" viewBox="0 0 {{ W }} {{ H }}" role="img" aria-label="Hosts and image flows">
      <rect class="zone" x="20" y="18" width="{{ W / 2 - 40 }}" height="{{ H - 36 }}" rx="14"/>
      <rect class="zone out" x="{{ W / 2 + 20 }}" y="18" width="{{ W / 2 - 40 }}" height="{{ H - 36 }}" rx="14"/>
      <line class="perim" x1="{{ W / 2 }}" y1="10" x2="{{ W / 2 }}" y2="{{ H - 10 }}"/>
      <text class="zl" x="40" y="42">INSIDE · YOUR NETWORK</text>
      <text class="zl" x="{{ W - 40 }}" y="42" text-anchor="end">OUTSIDE · INTERNET</text>
      {% for e in edges %}<path class="edge {{ e.tier }} {{ 'flow' if e.n_flagged else '' }}" data-e="{{ e.id }}" d="{{ e.path }}" stroke-width="{{ e.width }}"><title>{{ e.proto }} {{ e.src }} → {{ e.dst }}: {{ e.images|length }} image(s), {{ e.n_flagged }} flagged</title></path>{% endfor %}
      {% for e in edges %}<g class="elabel {{ e.tier }}" data-e="{{ e.id }}" transform="translate({{ e.lx }},{{ e.ly }})">
        <rect x="-44" y="-11" width="88" height="22" rx="11"/><text text-anchor="middle" y="4">{{ e.proto }} · {{ e.images|length }}{% if e.n_flagged %} · {{ e.n_flagged }}⚑{% endif %}</text></g>{% endfor %}
      {% for h in hosts %}<g class="node {{ 'flag' if h.flagged else '' }}" transform="translate({{ h.x }},{{ h.y }})">
        <circle r="20"/>{% if h.internal %}<path d="M-8,5 h16 M-7,5 v-9 h14 v9 M-3,9 h6"/>{% else %}<path d="M-9,0 a9,9 0 1,0 18,0 a9,9 0 1,0 -18,0 M-9,0 h18 M0,-9 c5,5 5,13 0,18 c-5,-5 -5,-13 0,-18"/>{% endif %}
        <text x="{{ -30 if h.internal else 30 }}" y="-2" text-anchor="{{ 'end' if h.internal else 'start' }}">{{ h.ip }}</text>
        <text class="sub" x="{{ -30 if h.internal else 30 }}" y="14" text-anchor="{{ 'end' if h.internal else 'start' }}">sent {{ h.sent }} · received {{ h.received }}{% if h.flagged %} · {{ h.flagged }} flagged{% endif %}</text></g>{% endfor %}
    </svg>
    <div class="legend"><span><i style="background:var(--high)"></i>High</span><span><i style="background:var(--med)"></i>Medium</span>
      <span><i style="background:var(--border-3)"></i>Clean</span><span>Moving dashes: flagged images on that flow · thicker: more images</span></div>
  </div>
  <div class="box"><h3><span id="lt">All carved images</span><button id="clear" type="button" hidden>Show all</button></h3>
    <table class="list"><thead><tr><th></th><th>File</th><th>Flow</th><th>Direction</th><th>Suspicion</th></tr></thead><tbody>
    {% for e in edges|reverse %}{% for i in e.images %}<tr data-e="{{ e.id }}">
      <td><img src="/{{ i.image }}" alt=""></td><td><a href="/file/{{ i.sha256 }}">{{ i.filename }}</a><div class="mono" style="color:var(--muted)">{{ i.artifact_id }}</div></td>
      <td class="mono">{{ e.proto }} {{ e.src }} → {{ e.dst }}</td>
      <td><span class="dir {{ 'out' if e.outbound else '' }}">{{ 'outbound' if e.outbound else 'inbound' if e.inbound else 'internal' if hosts|selectattr('ip', 'equalto', e.src)|map(attribute='internal')|first else 'external' }}</span></td>
      <td><span class="tier {{ i.tier }}">{{ i.tier }}</span> {{ '%.2f'|format(i.suspicion) }}</td></tr>{% endfor %}{% endfor %}
    </tbody></table>
  </div>
  {% else %}<div class="box"><div class="empty">No network flows yet. Scan a <b>.pcap</b> or <b>.pcapng</b> capture on the <a href="/">Scan</a> page and the hosts and image flows appear here.</div></div>{% endif %}
</main>
""" + _FOOTER + """
<script>
(function () {
  var map = document.getElementById('map'); if (!map) return;
  var rows = document.querySelectorAll('tbody tr[data-e]'), lt = document.getElementById('lt'), clr = document.getElementById('clear'), cur = null;
  function pick(id, label) {
    cur = (cur === id) ? null : id;
    map.classList.toggle('focus', cur !== null);
    map.querySelectorAll('[data-e]').forEach(function (el) { el.classList.toggle('on', el.getAttribute('data-e') === cur); });
    rows.forEach(function (r) { r.classList.toggle('hide', cur !== null && r.getAttribute('data-e') !== cur); });
    lt.textContent = cur === null ? 'All carved images' : label; clr.hidden = cur === null;
  }
  map.querySelectorAll('.edge, .elabel').forEach(function (el) {
    el.addEventListener('click', function () {
      var p = map.querySelector('.edge[data-e="' + el.getAttribute('data-e') + '"] title');
      pick(el.getAttribute('data-e'), p ? p.textContent : '');
    });
  });
  clr.addEventListener('click', function () { pick(cur, ''); });
})();
</script>
</body></html>"""

EVALUATION = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Evaluation</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:1120px; margin:0 auto; padding:2rem 1.25rem 0; }
.ph h1 { margin:0 0 .3rem; font-size:1.5rem; } .ph p { margin:0 0 1.4rem; color:var(--muted); max-width:780px; line-height:1.55; }
h2 { font-size:.78rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); margin:2rem 0 .8rem; }
.rqs { display:grid; grid-template-columns:repeat(auto-fill,minmax(330px,1fr)); gap:.9rem; }
.rq { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:1rem 1.1rem; display:flex; flex-direction:column; gap:.45rem; }
.rq .top { display:flex; justify-content:space-between; align-items:center; }
.rq .id { font-weight:800; color:var(--accent); letter-spacing:.04em; }
.badge { font-size:.66rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; padding:.18rem .55rem; border-radius:999px; }
.badge.on-track { background:rgb(var(--low-rgb) / .15); color:var(--low); } .badge.partial { background:rgb(var(--accent-rgb) / .14); color:var(--accent); }
.badge.observed { background:rgb(var(--med-rgb, 217 119 6) / .15); color:var(--med); } .badge.pending { background:var(--chip); color:var(--muted); }
.rq .q { font-weight:700; line-height:1.35; } .rq .t { font-size:.78rem; color:var(--muted); }
.rq .f { font-size:.86rem; color:var(--text-2); line-height:1.5; } .rq .n { font-size:.8rem; color:var(--muted); border-top:1px dashed var(--border-2); padding-top:.45rem; margin-top:auto; }
.box { background:var(--surface); border:1px solid var(--border); border-radius:12px; overflow:hidden; }
.grid2 { display:grid; grid-template-columns:minmax(0,1.15fr) minmax(0,1fr); gap:1rem; align-items:start; }
table.t { width:100%; border-collapse:collapse; font-size:.86rem; }
table.t th, table.t td { padding:.6rem .9rem; border-bottom:1px solid var(--border); text-align:left; }
table.t th { font-size:.7rem; letter-spacing:.07em; text-transform:uppercase; color:var(--muted); background:var(--surface-2); }
table.t tr:last-child td { border-bottom:0; }
.heat { text-align:center !important; font-weight:700; font-variant-numeric:tabular-nums; }
.bars { padding:1rem 1.1rem; display:flex; flex-direction:column; gap:1rem; }
.bar .lbl { display:flex; justify-content:space-between; font-size:.84rem; margin-bottom:.35rem; } .bar .lbl b { font-variant-numeric:tabular-nums; }
.track { position:relative; height:10px; background:var(--border); border-radius:5px; }
.track i { position:absolute; left:0; top:0; bottom:0; border-radius:5px; }
.track i.before { background:var(--border-3); } .track i.after { background:var(--accent); height:4px; top:3px; }
.better { font-size:.7rem; color:var(--low); font-weight:700; }
.key { font-size:.76rem; color:var(--muted); padding:0 1.1rem 1rem; } .key i { display:inline-block; width:16px; height:6px; border-radius:3px; margin:0 .3rem 0 .8rem; vertical-align:middle; }
.live { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.8rem; }
.kp { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:.9rem 1rem; }
.kp b { font-size:1.5rem; display:block; } .kp span { font-size:.78rem; color:var(--muted); }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.82rem; }
.note { font-size:.82rem; color:var(--muted); line-height:1.55; margin:.7rem 0 0; }
.mhead { display:flex; justify-content:space-between; gap:1rem; align-items:center; padding:.9rem 1rem; font-size:.84rem; color:var(--text-2); }
@media (max-width:860px) { .grid2 { grid-template-columns:1fr; } .live { grid-template-columns:1fr 1fr; } }
</style></head><body>
""" + _TOPBAR + """
<main class="wrap">
  <div class="ph"><h1>Evaluation</h1>
    <p>What the project set out to answer, what has been measured so far and what is still to come. Benchmark figures are from
      {{ '{:,}'.format(bench.images) }} held-out images ({{ bench.clean }} clean crops plus hidden-data versions; thresholds fitted on different photos), reproducible with
      <span class="mono">{{ bench.script }}</span>. Final results on BOSSbase and RAISE replace them in the report.</p></div>


  {% for m in measured %}{% set f = m.fusion.after %}{% set b = m.fusion.before %}
  <h2>Measured: {{ m.name }}{% if m.mismatch %} (cover-source mismatch{{ ', recalibrated' if m.recalibrated else '' }}){% endif %}</h2>
  <div class="box"><div class="mhead">
      <div><b>{{ m.n.images|int }} test images</b> from {{ m.split.test }} {{ 'unseen-source' if m.mismatch else 'held-out' }} covers · {{ m.split.train }} train · {{ m.split.calib }} calibration ·
        {{ m.size or 'original' }} px {{ 'grayscale' if m.grayscale else 'colour' }} · Layer 3 {{ 'on' if m.ml else 'off' }}{% if m.recalibrated %} · <b>thresholds refit on {{ m.split.calib }} clean covers from the new source</b>{% endif %} · NetSteg {{ m.version }} · {{ m.date }}</div>
      <span class="badge on-track">measured</span></div>
    <div class="grid2" style="padding:0 1rem 1rem">
      <table class="t"><thead><tr><th>Metric</th><th class="heat">No rule 2b</th><th class="heat">Rule 2b</th><th class="heat">95% CI</th></tr></thead><tbody>
        {% for key, label in [('clean_high','Clean flagged High'), ('clean_flagged','Clean flagged at all'), ('dr_at_fpr','Detected at 1% false alarms'), ('auc_pixel','AUC, pixel hiding')] %}
        {% set ci = f.ci[key] %}<tr><td>{{ label }}</td>
          {% if key == 'auc_pixel' %}<td class="heat">{{ '%.3f'|format(b[key] or 0) }}</td><td class="heat"><b>{{ '%.3f'|format(f[key] or 0) }}</b></td><td class="heat">{{ '%.3f'|format(ci[0]) }}–{{ '%.3f'|format(ci[1]) }}</td>
          {% else %}<td class="heat">{{ '%.1f'|format(b[key] * 100) }}%</td><td class="heat"><b>{{ '%.1f'|format(f[key] * 100) }}%</b></td><td class="heat">{{ '%.1f'|format(ci[0] * 100) }}–{{ '%.1f'|format(ci[1] * 100) }}%</td>{% endif %}</tr>{% endfor %}
      </tbody></table>
      <img src="/results/{{ m._path.split('/')[-1] }}/roc.png" alt="ROC curves for the fused score and each layer" style="width:100%;max-width:440px;justify-self:center;border-radius:8px;background:#fff">
    </div>
    <div class="grid2" style="padding:0 1rem 1rem">
      <table class="t"><thead><tr><th>Layer alone (RQ3)</th><th class="heat">AUC</th><th class="heat">At 1% FA</th></tr></thead><tbody>
        {% for k, v in m.layers.items() %}<tr><td>{{ k }}</td><td class="heat">{{ '%.3f'|format(v.auc) if v.auc is not none else '—' }}</td><td class="heat">{{ '%.1f'|format(v.dr_at_fpr * 100) }}%</td></tr>{% endfor %}
        <tr><td><b>Fused, rule 2b</b></td><td class="heat"><b>{{ '%.3f'|format(f.auc_pixel or 0) }}</b></td><td class="heat"><b>{{ '%.1f'|format(f.dr_at_fpr * 100) }}%</b></td></tr></tbody></table>
      <table class="t"><thead><tr><th>Technique (RQ2)</th><th class="heat">Rate</th><th class="heat">Flagged</th><th class="heat">AUC</th></tr></thead><tbody>
        {% for t in m.by_technique %}<tr><td>{{ t.label }}</td><td class="heat">{{ '—' if t.method in ('post_iend','private_chunk','large_text_chunk') else t.bpp ~ ' bpp' }}</td>
          <td class="heat" style="background:rgb(var(--accent-rgb) / {{ '%.2f'|format(t.flagged * 0.42) }})">{{ '%.0f'|format(t.flagged * 100) }}%</td><td class="heat">{{ '%.3f'|format(t.auc) if t.auc is not none else '—' }}</td></tr>{% endfor %}</tbody></table>
    </div>
    <p class="note" style="padding:0 1rem 1rem">Review effort (RQ5): {% for p in m.prevalence %}at {{ p.prevalence }}, the top 10% of the ranked list holds <b>{{ '%.0f'|format(p.found_in_top_10pct * 100) }}%</b> of hidden images (95% CI {{ '%.0f'|format(p.ci[0] * 100) }}–{{ '%.0f'|format(p.ci[1] * 100) }}%){{ '; ' if not loop.last else '.' }}{% endfor %}
      Reproduce: <span class="mono">netsteg experiment --covers &lt;folder&gt; --name {{ m.name }}{% if m.mismatch %} --test-covers &lt;folder&gt;{% endif %} --count {{ m.split.train + m.split.calib + m.split.test }} --seed {{ m.seed }}</span></p>
  </div>{% endfor %}
  <h2>Research questions</h2>
  <div class="rqs">{% for r in questions %}
    <article class="rq"><div class="top"><span class="id">{{ r.id }}</span><span class="badge {{ r.status }}">{{ {'on-track':'on track','partial':'partly answered','observed':'effect observed','pending':'to measure'}[r.status] }}</span></div>
      <div class="q">{{ r.q }}</div><div class="t">Target: {{ r.target }}</div><div class="f">{{ r.finding }}</div><div class="n">Next: {{ r.next }}</div></article>{% endfor %}
  </div>

  <h2>Detection by technique and payload (RQ2)</h2>
  <div class="grid2">
    <div class="box"><table class="t"><thead><tr><th>Technique</th>{% for r in detection[0].rates %}<th class="heat">{{ r }} bpp</th>{% endfor %}</tr></thead><tbody>
      {% for d in detection %}<tr><td>{{ d.method }}</td>{% for r, v in d.rates.items() %}<td class="heat" style="background:rgb(var(--accent-rgb) / {{ '%.2f'|format(v / 100 * 0.42) }})">{{ v }}%</td>{% endfor %}</tr>{% endfor %}
    </tbody></table>
      <p class="note" style="padding:0 1rem 1rem">Share of hidden-data images flagged Medium or High. The LSB matching row is the honest weak spot: it changes values by ±1, which leaves no pairs fingerprint. Each file's <b>Limits</b> tab measures the same thing on that image.</p></div>
    <div class="box"><div class="bars">{% for m in rule2b %}{% set mx = 1 if m.unit == '' else 100 %}
      <div class="bar"><div class="lbl"><span>{{ m.metric }}</span><b>{{ m.before }}{{ m.unit }} → {{ m.after }}{{ m.unit }} <span class="better">{{ m.better }} is better</span></b></div>
        <div class="track"><i class="before" style="width:{{ m.before / mx * 100 }}%"></i><i class="after" style="width:{{ m.after / mx * 100 }}%"></i></div></div>{% endfor %}
      </div><div class="key">Rule 2b (RQ3/RQ4):<i style="background:var(--border-3)"></i>plain noisy-OR<i style="background:var(--accent)"></i>chi-square and ML count only when RS or SPA agree</div></div>
  </div>

  <h2>Operating points in use</h2>
  <div class="box">{% if op_layers %}<table class="t"><thead><tr><th>Layer</th><th>Fires above</th><th>Clean median</th><th>Fitted on</th><th>Target false-alarm rate</th></tr></thead><tbody>
    {% for l in op_layers %}<tr><td>{{ l.title }}</td><td class="mono">{{ '%.4f'|format(l.threshold) }}</td><td class="mono">{{ '%.4f'|format(l.clean_median or 0) }}</td>
      <td>{{ l.n_clean }} clean images</td><td>{{ '%.0f'|format((op.target_fpr or 0.01) * 100) }}%</td></tr>{% endfor %}
  </tbody></table>
  <p class="note" style="padding:0 1rem 1rem">The ML layer's clean median sits close to its threshold, which is the cover-source mismatch of RQ4 in one number: on photos unlike its training set it already scores clean images high.{% if op.fitted_on %} Fitted {{ op.fitted_on.date }} on {{ op.fitted_on.images }}.{% endif %}</p>
  {% else %}<p class="note" style="padding:1rem">No operating-points file loaded: layers use the default fire point of 0.5. Run <span class="mono">netsteg demo</span> or start with <span class="mono">--thresholds</span>.</p>{% endif %}</div>

  <h2>This session, live</h2>
  <div class="live">
    <div class="kp"><b>{{ live.files }}</b><span>files scanned</span></div>
    <div class="kp"><b>{{ live.complete }}/{{ live.carved }}</b><span>carved from captures, structurally complete (RQ1)</span></div>
    <div class="kp"><b>{{ live.flagged }}</b><span>flagged Medium or High</span></div>
    <div class="kp"><b>{{ live.review_pct }}%</b><span>of files an analyst must open (RQ5 review load)</span></div>
  </div>

  <h2>Tried and not adopted</h2>
  <div class="box"><table class="t"><thead><tr><th>Idea</th><th>Why not</th></tr></thead><tbody>
    {% for a, b in tried %}<tr><td>{{ a }}</td><td>{{ b }}</td></tr>{% endfor %}</tbody></table></div>
  <p class="note">Full method and numbers: <span class="mono">docs/accuracy.md</span>. Negative results are kept on purpose: they show where the limits are and why the design is what it is.</p>
</main>
""" + _FOOTER + """
</body></html>"""

ACCOUNT = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Account</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:1040px; margin:0 auto; padding:2rem 1.25rem 0; }
.acc { display:grid; grid-template-columns:230px minmax(0,1fr); gap:1.6rem; align-items:start; }
.side { position:sticky; top:72px; display:flex; flex-direction:column; gap:.15rem; }
.side a { display:flex; gap:.6rem; align-items:center; padding:.5rem .7rem; border-radius:8px; color:var(--text-2); font-size:.88rem; }
.side a svg { width:17px; height:17px; color:var(--muted); } .side a:hover { background:var(--surface-2); text-decoration:none; }
.prof { display:flex; gap:1rem; align-items:center; margin-bottom:1.4rem; }
.prof .avatar { width:58px; height:58px; font-size:1.5rem; }
.prof h1 { margin:0; font-size:1.45rem; } .prof p { margin:.15rem 0 0; color:var(--muted); font-size:.86rem; }
.role { font-size:.66rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; padding:.15rem .5rem; border-radius:999px;
        background:rgb(var(--accent-rgb) / .14); color:var(--accent); margin-left:.4rem; vertical-align:3px; }
.card { background:var(--surface); border:1px solid var(--border); border-radius:12px; margin-bottom:1.1rem; scroll-margin-top:72px; }
.card > header { padding:1rem 1.2rem .9rem; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; gap:1rem; }
.card > header h2 { margin:0; font-size:1rem; } .card > header p { margin:.2rem 0 0; color:var(--muted); font-size:.84rem; }
.card .body { padding:1.1rem 1.2rem; }
dl.facts { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:.8rem 1.2rem; margin:0; }
dl.facts dt { font-size:.7rem; letter-spacing:.07em; text-transform:uppercase; color:var(--muted); } dl.facts dd { margin:.15rem 0 0; font-size:.9rem; }
form.f { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:.8rem 1rem; max-width:620px; }
form.f .full { grid-column:1/-1; }
label { display:block; font-size:.72rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-bottom:.3rem; }
input.in { width:100%; padding:.6rem .75rem; border-radius:8px; border:1px solid var(--border-2); background:var(--input); color:var(--text); font:inherit; }
input.in:focus { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px rgb(var(--accent-rgb) / .15); }
input.code { font-size:1.25rem; letter-spacing:.3em; text-align:center; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; max-width:220px; }
.status { display:inline-flex; align-items:center; gap:.4rem; font-size:.72rem; font-weight:800; letter-spacing:.07em; text-transform:uppercase;
          padding:.25rem .65rem; border-radius:999px; background:var(--chip); color:var(--muted); white-space:nowrap; }
.status.on { background:rgb(var(--low-rgb) / .15); color:var(--low); } .status .d { width:7px; height:7px; border-radius:50%; background:currentColor; }
.flash { border-radius:10px; padding:.75rem 1rem; margin-bottom:1rem; font-size:.9rem; border:1px solid; }
.flash.ok { border-color:rgb(var(--low-rgb) / .45); background:rgb(var(--low-rgb) / .08); }
.flash.err { border-color:rgb(var(--high-rgb) / .45); background:rgb(var(--high-rgb) / .07); color:var(--high-text); }
.steps { display:grid; grid-template-columns:auto minmax(0,1fr); gap:1.4rem; align-items:start; }
.qr { background:#fff; border-radius:12px; padding:.6rem; border:1px solid var(--border); line-height:0; }
.qr svg { width:200px; height:200px; }
.step { display:flex; gap:.7rem; margin-bottom:1rem; } .step .n { width:24px; height:24px; border-radius:50%; flex:none; display:grid; place-items:center;
  background:rgb(var(--accent-rgb) / .15); color:var(--accent); font-weight:800; font-size:.8rem; }
.step p { margin:.1rem 0 0; color:var(--text-2); font-size:.88rem; line-height:1.5; }
.secret { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.92rem; background:var(--surface-2); border:1px dashed var(--border-3);
          border-radius:8px; padding:.45rem .7rem; display:inline-block; margin-top:.35rem; letter-spacing:.06em; user-select:all; }
.codes { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.5rem; margin:.8rem 0; }
.codes code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:var(--surface-2); border:1px solid var(--border); border-radius:6px;
              padding:.45rem; text-align:center; font-size:.9rem; }
.row { display:flex; gap:.6rem; flex-wrap:wrap; align-items:center; }
.apps { font-size:.8rem; color:var(--muted); }
.split { display:grid; grid-template-columns:1fr 1fr; gap:1.2rem; }
.split > div { border:1px solid var(--border); border-radius:10px; padding:1rem; }
.split h3 { margin:0 0 .3rem; font-size:.92rem; } .split p { margin:0 0 .8rem; color:var(--muted); font-size:.84rem; }
.btn.danger { border-color:rgb(var(--high-rgb) / .5); color:var(--high-text); }
table.act { width:100%; border-collapse:collapse; font-size:.84rem; }
table.act td { padding:.55rem 1.2rem; border-bottom:1px solid var(--border); } table.act tr:last-child td { border-bottom:0; }
table.act td:first-child { color:var(--muted); white-space:nowrap; width:1%; }
.empty { padding:1.2rem; color:var(--muted); font-size:.88rem; }
@media (max-width:860px) { .acc { grid-template-columns:1fr; } .side { position:static; flex-direction:row; flex-wrap:wrap; }
  dl.facts, .split, form.f { grid-template-columns:1fr; } .steps { grid-template-columns:1fr; } .codes { grid-template-columns:1fr 1fr; } }
@media print { .topbar, .site-footer, .side, form { display:none !important; } }
</style></head><body>
""" + _TOPBAR + """
<main class="wrap">
  {% if msg %}<div class="flash ok" role="status">{{ msg }}</div>{% endif %}
  {% if err %}<div class="flash err" role="alert">{{ err }}</div>{% endif %}
  <div class="prof"><span class="avatar">{{ user[0] }}</span><div><h1>{{ user }}<span class="role">{{ me.role or 'analyst' }}</span></h1>
    <p>Local account on this computer · {% if me.mfa %}protected by password and two-factor sign-in{% else %}protected by password only{% endif %}</p></div></div>
  <div class="acc">
    <nav class="side" aria-label="Account sections">
      <a href="#profile">""" + icon("user") + """Profile</a>
      <a href="#security">""" + icon("key") + """Password</a>
      <a href="#mfa">""" + icon("shield") + """Two-factor (MFA)</a>
      <a href="#activity">""" + icon("clock") + """My activity</a>
    </nav>
    <div>
      <section class="card" id="profile"><header><div><h2>Profile</h2><p>Your name is recorded against every scan, decision and download.</p></div></header>
        <div class="body"><dl class="facts">
          <div><dt>User name</dt><dd class="mono">{{ user }}</dd></div>
          <div><dt>Role</dt><dd>{{ (me.role or 'analyst')|capitalize }}</dd></div>
          <div><dt>Created</dt><dd>{{ (me.created or '—').replace('T', ' ')[:16] }}</dd></div>
          <div><dt>Last sign-in</dt><dd>{{ (me.last_login or '—').replace('T', ' ')[:16] }}</dd></div>
          <div><dt>Password changed</dt><dd>{{ (me.password_changed or 'never').replace('T', ' ')[:16] }}</dd></div>
          <div><dt>Accounts on this computer</dt><dd>{{ n_users }}</dd></div>
        </dl></div></section>

      <section class="card" id="security"><header><div><h2>Change password</h2><p>At least 8 characters. Other open sessions for this account are signed out.</p></div></header>
        <div class="body"><form class="f" method="post" action="/account/password" autocomplete="on">
          <input type="text" name="user" value="{{ user }}" autocomplete="username" hidden>
          <div class="full"><label for="cur">Current password</label><input class="in" id="cur" name="current" type="password" autocomplete="current-password" required></div>
          <div><label for="n1">New password</label><input class="in" id="n1" name="new" type="password" autocomplete="new-password" minlength="8" required></div>
          <div><label for="n2">Confirm new password</label><input class="in" id="n2" name="new2" type="password" autocomplete="new-password" minlength="8" required></div>
          {% if me.mfa %}<div class="full"><label for="pc">Authentication code</label><input class="in code" id="pc" name="code" inputmode="numeric" autocomplete="one-time-code" required placeholder="123456"></div>{% endif %}
          <div class="full"><button class="btn primary" type="submit">Update password</button></div>
        </form></div></section>

      <section class="card" id="mfa"><header><div><h2>Two-factor authentication (MFA)</h2>
          <p>After your password, NetSteg asks for a 6-digit code from an authenticator app on your phone. A stolen password alone is then not enough.</p></div>
          <span class="status {{ 'on' if me.mfa else '' }}"><span class="d"></span>{{ 'On' if me.mfa else 'Off' }}</span></header>
        <div class="body">
        {% if codes %}
          <h3 style="margin:0 0 .2rem;font-size:.95rem">Your recovery codes</h3>
          <p class="apps">Each code works once, if you lose your phone. Store them somewhere safe (a password manager, or printed). They will not be shown again.</p>
          <div class="codes" id="codes">{% for c in codes %}<code>{{ c }}</code>{% endfor %}</div>
          <div class="row"><button class="btn" type="button" id="copyCodes">Copy codes</button><button class="btn" type="button" data-print>Print</button>
            <a class="btn" download="netsteg-recovery-codes.txt" id="dlCodes" href="#">Download .txt</a></div>
        {% elif setup %}
          <div class="steps">
            <div class="qr" aria-label="QR code for your authenticator app">{% if setup.qr %}{{ setup.qr|safe }}{% else %}<div style="width:200px;height:200px;display:grid;place-items:center;color:#334;font-size:.8rem;line-height:1.4;text-align:center;padding:1rem">Install <code>segno</code> to show a QR code. Use the key instead.</div>{% endif %}</div>
            <div>
              <div class="step"><span class="n">1</span><div><b>Scan the QR code</b><p>Use Google Authenticator, Microsoft Authenticator, Authy, 1Password or any TOTP app.
                Can't scan? Choose "enter a setup key" and type:</p><span class="secret">{{ setup.grouped }}</span></div></div>
              <div class="step"><span class="n">2</span><div><b>Enter the 6-digit code it shows</b><p>This proves your app is set up before MFA is switched on.</p>
                <form method="post" action="/account/mfa/enable" class="row" style="margin-top:.6rem">
                  <input class="in code" name="code" inputmode="numeric" autocomplete="one-time-code" required placeholder="123456" autofocus aria-label="6-digit code">
                  <button class="btn primary" type="submit">Verify and turn on</button></form></div></div>
              <a href="/account#mfa" class="apps">Cancel</a>
            </div>
          </div>
        {% elif me.mfa %}
          <dl class="facts" style="margin-bottom:1.1rem">
            <div><dt>Turned on</dt><dd>{{ (me.mfa_since or '—').replace('T', ' ')[:16] }}</dd></div>
            <div><dt>Method</dt><dd>Authenticator app (TOTP)</dd></div>
            <div><dt>Recovery codes left</dt><dd>{{ me.recovery_left }} of 8{% if me.recovery_left < 3 %} · <b style="color:var(--high-text)">make new ones</b>{% endif %}</dd></div>
          </dl>
          <div class="split">
            <div><h3>New recovery codes</h3><p>Replaces all unused codes. Enter a current code from your app.</p>
              <form method="post" action="/account/mfa/recovery" class="row"><input class="in code" name="code" inputmode="numeric" autocomplete="one-time-code" required placeholder="123456" aria-label="Code">
                <button class="btn" type="submit">Generate</button></form></div>
            <div><h3>Turn off two-factor sign-in</h3><p>Needs your password and a current code.</p>
              <form method="post" action="/account/mfa/disable" style="display:grid;gap:.5rem">
                <input class="in" name="password" type="password" autocomplete="current-password" required placeholder="Password" aria-label="Password">
                <div class="row"><input class="in code" name="code" inputmode="numeric" autocomplete="one-time-code" required placeholder="123456" aria-label="Code">
                <button class="btn danger" type="submit">Turn off</button></div></form></div>
          </div>
        {% else %}
          <div class="row" style="justify-content:space-between">
            <p style="margin:0;color:var(--text-2);font-size:.9rem;max-width:520px">You handle evidence: protect this account with a second factor. It takes about a minute and works offline: codes are made on your phone, nothing is sent anywhere.</p>
            <form method="post" action="/account/mfa/start"><button class="btn primary" type="submit">""" + icon("shield") + """ Add MFA</button></form>
          </div>
        {% endif %}
        </div></section>

      <section class="card" id="activity"><header><div><h2>My activity</h2><p>Your latest entries in the tamper-evident audit log.</p></div><a class="btn" href="/case">Case report</a></header>
        {% if activity %}<table class="act">{% for r in activity %}<tr><td class="mono">{{ (r.time or '').replace('T', ' ')[:16] }}</td>
          <td>{{ r.action|replace('_', ' ')|capitalize }}{% for k, v in r.items() if k not in ('time', 'user', 'action', 'prev', 'hash', 'mac', 'kid') %} · {{ k|replace('_', ' ') }}: {{ v }}{% endfor %}</td></tr>{% endfor %}</table>
        {% else %}<div class="empty">Nothing yet.</div>{% endif %}
      </section>
    </div>
  </div>
</main>
""" + _FOOTER + """
{% if codes or setup %}<script>document.getElementById('mfa').scrollIntoView({ block: 'start' });</script>
{% elif err and ('password' in err|lower or 'match' in err|lower) %}<script>document.getElementById('security').scrollIntoView({ block: 'start' });</script>{% endif %}
<script>
(function () {
  var c = document.getElementById('codes'); if (!c) return;
  var txt = 'NetSteg recovery codes for {{ user }} (each works once)\\n\\n' + Array.prototype.map.call(c.querySelectorAll('code'), function (x) { return x.textContent; }).join('\\n') + '\\n';
  document.getElementById('dlCodes').href = 'data:text/plain;charset=utf-8,' + encodeURIComponent(txt);
  document.getElementById('copyCodes').addEventListener('click', function (e) {
    navigator.clipboard.writeText(txt).then(function () { e.target.textContent = 'Copied'; });
  });
})();
</script>
</body></html>"""

DOWNLOADS = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Download</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:1080px; margin:0 auto; padding:2rem 1.25rem 0; }
.dhero { display:flex; justify-content:space-between; gap:1.5rem; align-items:flex-end; flex-wrap:wrap; margin-bottom:1.4rem; }
.dhero h1 { margin:0 0 .35rem; font-size:1.6rem; } .dhero p { margin:0; color:var(--muted); max-width:620px; line-height:1.55; }
.chips { display:flex; gap:.5rem; flex-wrap:wrap; }
.vchip { display:inline-flex; align-items:center; gap:.4rem; font-size:.78rem; font-weight:700; padding:.3rem .7rem; border-radius:999px; border:1px solid var(--border-2); background:var(--surface); }
.vchip i { width:7px; height:7px; border-radius:50%; background:var(--low); } .vchip.acc i { background:var(--accent); }
h2 { font-size:.78rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); margin:2rem 0 .8rem; }
.get { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:1rem; }
.gcard { background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:1.1rem 1.15rem; display:flex; flex-direction:column; gap:.55rem; }
.gcard.main { border-color:rgb(var(--accent-rgb) / .55); box-shadow:0 10px 30px rgb(var(--accent-rgb) / .08); }
.gcard .ic { width:38px; height:38px; border-radius:10px; display:grid; place-items:center; background:rgb(var(--accent-rgb) / .12); color:var(--accent); }
.gcard .ic svg { width:20px; height:20px; } .gcard h3 { margin:0; font-size:1rem; } .gcard p { margin:0; color:var(--text-2); font-size:.86rem; line-height:1.5; }
.gcard .meta { font-size:.74rem; color:var(--muted); line-height:1.5; word-break:break-all; } .gcard .acts { margin-top:auto; display:flex; gap:.5rem; flex-wrap:wrap; }
.cmd { position:relative; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.78rem; background:var(--surface-2); border:1px solid var(--border);
  border-radius:8px; padding:.55rem 2.6rem .55rem .7rem; white-space:pre-wrap; word-break:break-all; color:var(--text); margin:0; }
.cmd button { position:absolute; top:.35rem; right:.35rem; font:inherit; font-size:.68rem; border:1px solid var(--border-2); background:var(--surface); color:var(--muted);
  border-radius:6px; padding:.15rem .4rem; cursor:pointer; } .cmd button:hover { color:var(--accent); border-color:var(--accent); }
.note { font-size:.8rem; color:var(--muted); line-height:1.5; }
.os { background:var(--surface); border:1px solid var(--border); border-radius:14px; overflow:hidden; }
.os .tabs { display:flex; border-bottom:1px solid var(--border); background:var(--surface-2); }
.os .tabs button { font:inherit; font-size:.86rem; font-weight:600; background:none; border:0; border-bottom:2px solid transparent; color:var(--muted); padding:.75rem 1.1rem; cursor:pointer; }
.os .tabs button.on { color:var(--accent); border-bottom-color:var(--accent); background:var(--surface); }
.os .pane { padding:1.1rem 1.2rem; } .steps { counter-reset:s; display:flex; flex-direction:column; gap:1rem; margin:0; padding:0; list-style:none; }
.steps li { display:grid; grid-template-columns:28px minmax(0,1fr); gap:.8rem; } .steps li::before { counter-increment:s; content:counter(s); width:26px; height:26px; border-radius:50%;
  display:grid; place-items:center; font-size:.78rem; font-weight:800; background:rgb(var(--accent-rgb) / .14); color:var(--accent); }
.steps b { display:block; margin-bottom:.3rem; font-size:.92rem; } .steps p { margin:0 0 .45rem; color:var(--text-2); font-size:.85rem; }
.tl { position:relative; display:flex; flex-direction:column; gap:1rem; padding-left:1.4rem; }
.tl::before { content:""; position:absolute; left:6px; top:8px; bottom:8px; width:2px; background:var(--border); }
.rel { position:relative; background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:1rem 1.15rem; }
.rel::before { content:""; position:absolute; left:-1.4rem; top:1.15rem; width:14px; height:14px; border-radius:50%; background:var(--surface); border:3px solid var(--border-3); }
.rel.released::before { border-color:var(--low); } .rel.unreleased::before { border-color:var(--accent); } .rel.planned::before { border-style:dashed; }
.rel.running { border-color:rgb(var(--accent-rgb) / .55); }
.rh { display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; align-items:baseline; }
.rh h3 { margin:0; font-size:1.05rem; } .rh h3 span { color:var(--muted); font-weight:500; margin-left:.4rem; font-size:.9rem; }
.badges { display:flex; gap:.35rem; flex-wrap:wrap; }
.bdg { font-size:.64rem; font-weight:800; letter-spacing:.07em; text-transform:uppercase; padding:.18rem .55rem; border-radius:999px; background:var(--chip); color:var(--muted); }
.bdg.released { background:rgb(var(--low-rgb) / .15); color:var(--low); } .bdg.unreleased, .bdg.run { background:rgb(var(--accent-rgb) / .14); color:var(--accent); }
.bdg.planned { background:rgb(var(--med-rgb) / .14); color:var(--med-text); }
.rel ul { margin:.6rem 0 .7rem; padding-left:1.1rem; color:var(--text-2); font-size:.86rem; line-height:1.55; }
.rel .acts { display:flex; gap:.5rem; flex-wrap:wrap; align-items:center; }
table.req { width:100%; border-collapse:collapse; font-size:.86rem; background:var(--surface); border:1px solid var(--border); border-radius:12px; overflow:hidden; }
table.req th, table.req td { text-align:left; padding:.6rem .9rem; border-bottom:1px solid var(--border); } table.req th { width:28%; color:var(--muted); font-weight:600; }
table.req tr:last-child th, table.req tr:last-child td { border-bottom:0; }
.upd { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:1rem; }
.upd > div { background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:1rem 1.1rem; }
.upd h3 { margin:0 0 .4rem; font-size:.95rem; } #chk { margin-top:.6rem; font-size:.85rem; }
@media (max-width:860px) { .get, .upd { grid-template-columns:1fr; } }
</style></head><body>
""" + _TOPBAR + """
<main class="wrap">
  <div class="dhero"><div><h1>Download and versions</h1>
    <p>Install NetSteg-Triage on another computer, pick a specific version for your evaluation, or check what changed. Everything below works without sending anything from this computer, except the optional update check.</p></div>
    <div class="chips"><span class="vchip acc"><i></i>Running v{{ version }}</span>{% if latest %}<span class="vchip"><i></i>Latest release {{ latest.tag }}</span>{% endif %}</div></div>

  <h2>Get it</h2>
  <div class="get">
    <div class="gcard main"><span class="ic">""" + icon("case") + """</span><h3>This exact copy</h3>
      <p>A .zip of the source this server is running (v{{ version }}), built on this computer. Works offline and without GitHub access.</p>
      {% if src %}<div class="meta">{{ src.files }} files · {{ src.size }}<br>SHA-256 <span class="mono">{{ src.sha256 }}</span></div>
      <div class="acts"><a class="btn primary" href="/downloads/source.zip">Download .zip</a></div>
      <div class="note">Only files tracked by git: never datasets, captures, trained models or accounts.</div>
      {% else %}<div class="note">Not available: this copy was installed as a package, not from a project folder. Use GitHub or pip.</div>{% endif %}</div>
    <div class="gcard"><span class="ic">""" + icon("code") + """</span><h3>From GitHub</h3>
      <p>Latest tagged release{% if latest %} <b>{{ latest.tag }}</b> ({{ latest.date }}){% endif %} as an archive, or clone the repository.</p>
      {% if latest %}<div class="acts"><a class="btn" href="{{ latest.urls.zip }}" target="_blank" rel="noopener">.zip</a><a class="btn" href="{{ latest.urls.tar }}" target="_blank" rel="noopener">.tar.gz</a>
        <a class="btn" href="{{ repo }}/tags" target="_blank" rel="noopener">All tags</a></div>{% endif %}
      <pre class="cmd">git clone {{ repo }}.git<button type="button">Copy</button></pre>
      <div class="note">The repository is private: sign in to GitHub with an account that has access (Group 6 and reviewers).</div></div>
    <div class="gcard"><span class="ic">""" + icon("scan") + """</span><h3>With pip</h3>
      <p>Install straight into a Python environment, pinned to a version.</p>
      {% if latest %}<pre class="cmd">{{ latest.urls.pip }}<button type="button">Copy</button></pre>{% endif %}
      <pre class="cmd">pip install "git+{{ repo }}.git@main"<button type="button">Copy</button></pre>
      <div class="note">Needs GitHub access (private repository). Add <span class="mono">[demo]</span> for the sample photos used by <span class="mono">netsteg demo</span>.</div></div>
  </div>

  <h2>Install on another computer</h2>
  <div class="os">
    <div class="tabs" role="tablist">{% for k, label in [('mac','macOS'), ('win','Windows'), ('linux','Linux')] %}<button type="button" role="tab" data-os="{{ k }}" class="{{ 'on' if loop.first else '' }}">{{ label }}</button>{% endfor %}</div>
    {% for k in ['mac', 'win', 'linux'] %}<div class="pane" data-ospane="{{ k }}" {{ '' if loop.first else 'hidden' }}><ol class="steps">
      <li><div><b>Install Python 3.11 or newer</b>
        <p>{% if k == 'mac' %}From python.org, or with Homebrew:{% elif k == 'win' %}From python.org (tick "Add python.exe to PATH"), or:{% else %}Most distributions have it; otherwise:{% endif %}</p>
        <pre class="cmd">{% if k == 'mac' %}brew install python@3.12{% elif k == 'win' %}winget install Python.Python.3.12{% else %}sudo apt install python3 python3-venv python3-pip{% endif %}<button type="button">Copy</button></pre></div></li>
      <li><div><b>Unzip and open a terminal in the folder</b><p>Use the .zip from "This exact copy" or GitHub, or clone the repository.</p>
        <pre class="cmd">cd NetSteg-Triage-{{ version }}<button type="button">Copy</button></pre></div></li>
      <li><div><b>Create an environment and install</b>
        <pre class="cmd">{% if k == 'win' %}py -3.12 -m venv .venv
.venv\\Scripts\\activate{% else %}python3 -m venv .venv
source .venv/bin/activate{% endif %}
pip install -e ".[demo]"<button type="button">Copy</button></pre></div></li>
      <li><div><b>Check it works</b><pre class="cmd">netsteg --version<button type="button">Copy</button></pre><p>It should print <span class="mono">netsteg {{ version }}</span>.</p></div></li>
      <li><div><b>Run it</b><p>Build the demo once (about a minute), then open the scan portal in your browser.</p>
        <pre class="cmd">netsteg demo --fresh
netsteg scan<button type="button">Copy</button></pre></div></li>
    </ol></div>{% endfor %}
  </div>

  <h2>Versions</h2>
  <div class="tl">{% for r in releases %}
    <article class="rel {{ r.status }} {{ 'running' if r.version == version else '' }}">
      <div class="rh"><h3>v{{ r.version }}<span>{{ r.name }}</span></h3>
        <div class="badges">{% if r.version == version %}<span class="bdg run">Running here</span>{% endif %}
          {% if latest and r.tag == latest.tag %}<span class="bdg released">Latest release</span>{% endif %}
          <span class="bdg {{ r.status }}">{{ {'released':'Released','unreleased':'Not tagged yet','planned':'Planned','milestone':'Milestone'}[r.status] }}</span>
          <span class="bdg">{{ 'due ' if r.status == 'planned' else '' }}{{ r.date }}</span></div></div>
      <ul>{% for h in r.highlights %}<li>{{ h }}</li>{% endfor %}</ul>
      <div class="acts">{% if r.urls %}<a class="btn" href="{{ r.urls.zip }}" target="_blank" rel="noopener">Download .zip</a><a class="btn" href="{{ r.urls.page }}" target="_blank" rel="noopener">Browse on GitHub</a>
        <pre class="cmd" style="flex:1;min-width:260px">{{ r.urls.pip }}<button type="button">Copy</button></pre>
        {% elif r.version == version and src %}<a class="btn" href="/downloads/source.zip">Download this copy</a><span class="note">Tag it from a terminal with git tag to publish it.</span>
        {% elif r.status == 'planned' %}<span class="note">Will be tagged at submission.</span>{% else %}<span class="note">Part of the history on main; no separate download.</span>{% endif %}</div>
    </article>{% endfor %}
  </div>

  <h2>Update and check</h2>
  <div class="upd">
    <div><h3>Update an installed copy</h3><pre class="cmd">git pull
pip install -e ".[demo]"<button type="button">Copy</button></pre><p class="note">Or switch to a specific version: <span class="mono">git checkout v0.9-demo</span>. Restart <span class="mono">netsteg scan</span> afterwards.</p></div>
    <div><h3>Is there a newer version?</h3><p class="note">The list above is built into this copy (v{{ version }}); this page
      never contacts the internet by itself. The button opens GitHub's list of versions in a new browser tab: compare it with
      {% if known_tags %}{{ known_tags|join(', ') }}{% else %}the versions above{% endif %}.</p>
      <a class="btn" id="chkBtn" href="{{ repo }}/tags" target="_blank" rel="noopener noreferrer">Check GitHub for updates</a></div>
  </div>

  <h2>Requirements</h2>
  <table class="req">
    <tr><th>Python</th><td>3.11 or newer</td></tr>
    <tr><th>Systems</th><td>macOS 12+, Windows 10/11, Linux. Tested on macOS (Apple silicon) and Ubuntu in CI.</td></tr>
    <tr><th>Memory and disk</th><td>4 GB RAM; about 1 GB for the environment and demo files</td></tr>
    <tr><th>Installed with it</th><td>numpy, pillow, pandas, scikit-learn, matplotlib, jinja2, dpkt, segno (QR codes for MFA)</td></tr>
    <tr><th>Optional</th><td><span class="mono">[demo]</span> scikit-image sample photos · Wireshark to view captures · an AI provider key or Ollama for the assistant's AI mode</td></tr>
    <tr><th>Network</th><td>None needed to scan. Sign-in, scans and reports stay on the computer.</td></tr>
  </table>
</main>
""" + _FOOTER + """
<script>
(function () {
  document.querySelectorAll('.cmd button').forEach(function (b) {
    b.addEventListener('click', function () {
      var t = b.parentNode.firstChild.textContent.replace(/\\s+$/, '');
      navigator.clipboard.writeText(t).then(function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1400); });
    });
  });
  document.querySelectorAll('.os .tabs button').forEach(function (b) {
    b.addEventListener('click', function () {
      document.querySelectorAll('.os .tabs button').forEach(function (x) { x.classList.toggle('on', x === b); });
      document.querySelectorAll('[data-ospane]').forEach(function (p) { p.hidden = p.dataset.ospane !== b.dataset.os; });
    });
  });
  var guess = /Win/.test(navigator.platform) ? 'win' : /Linux/.test(navigator.platform) ? 'linux' : 'mac';
  var gb = document.querySelector('.os .tabs [data-os="' + guess + '"]'); if (gb) gb.click();
})();
</script>
</body></html>"""

REPO_URL = "https://github.com/vic2312tor/NetSteg-Triage"

SUPPORT = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · Support</title>
""" + THEME_HEAD + """
<style>""" + _BASE_CSS + r"""
.wrap { max-width:1040px; margin:0 auto; padding:2.5rem 1.25rem 0; }
.head { text-align:center; margin-bottom:2rem; } .head .ns-logo { margin:0 auto; }
.head h1 { margin:.6rem 0 .3rem; font-size:1.9rem; } .head p { color:var(--muted); margin:0; }
.cards { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:1rem; margin-bottom:2rem; }
.c { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:1.1rem 1.2rem; color:var(--text); }
a.c:hover { border-color:var(--border-2); text-decoration:none; }
.c .ic { width:36px; height:36px; border-radius:9px; display:grid; place-items:center; background:rgb(var(--accent-rgb) / .12); color:var(--accent); margin-bottom:.7rem; }
.c .ic svg { width:19px; height:19px; } .c b { display:block; margin-bottom:.2rem; } .c span { color:var(--muted); font-size:.85rem; }
h2 { font-size:.78rem; letter-spacing:.08em; text-transform:uppercase; color:var(--muted); margin:2rem 0 .7rem; }
.box { background:var(--surface); border:1px solid var(--border); border-radius:12px; overflow:hidden; }
.steps { display:grid; grid-template-columns:repeat(3,1fr); }
.step { padding:1.1rem 1.2rem; } .step + .step { border-left:1px solid var(--border); }
.step .n { display:inline-grid; place-items:center; width:24px; height:24px; border-radius:50%; background:var(--accent-2); color:var(--on-accent);
           font-weight:700; font-size:.8rem; margin-bottom:.5rem; }
.step b { display:block; margin-bottom:.25rem; } .step span { color:var(--muted); font-size:.86rem; }
table { width:100%; border-collapse:collapse; font-size:.88rem; }
th, td { text-align:left; padding:.7rem 1rem; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--muted); font-size:.72rem; letter-spacing:.07em; text-transform:uppercase; background:var(--surface-2); }
tr:last-child td { border-bottom:0; }
details { border-bottom:1px solid var(--border); } details:last-child { border-bottom:0; }
summary { cursor:pointer; padding:.9rem 1.1rem; font-weight:600; list-style:none; display:flex; justify-content:space-between; gap:1rem; }
summary::-webkit-details-marker { display:none; }
summary::after { content:"+"; color:var(--muted); font-weight:400; } details[open] summary::after { content:"–"; }
details p { margin:0; padding:0 1.1rem 1rem; color:var(--text-2); font-size:.9rem; line-height:1.55; }
kbd { font-family:inherit; font-size:.75rem; border:1px solid var(--border-2); border-bottom-width:2px; border-radius:4px; padding:.05rem .4rem; background:var(--surface-2); }
code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.85em; background:var(--chip); padding:.05rem .35rem; border-radius:4px; }
.sys { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.8rem; white-space:pre-wrap; padding:1rem; margin:0; color:var(--text-2); }
.row2 { display:grid; grid-template-columns:1fr 1fr; gap:1rem; }
.tier { font-size:.72rem; font-weight:700; padding:.12rem .5rem; border-radius:999px; }
.tier.high { background:rgb(var(--high-rgb) / .14); color:var(--high-text); } .tier.medium { background:rgb(var(--med-rgb) / .14); color:var(--med-text); }
.tier.low { background:rgb(var(--low-rgb) / .12); color:var(--low-text); }
@media (max-width:800px) { .cards, .steps, .row2 { grid-template-columns:1fr; } .step + .step { border-left:0; border-top:1px solid var(--border); } }
</style></head><body>
""" + _TOPBAR + r"""
<main class="wrap">
  <div class="head">{{ hero_logo|safe }}<h1>How can we help?</h1><p>Guides, answers and a way to report a problem with NetSteg.</p></div>

  <div class="cards">
    <a class="c" href="#start"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 3l14 9-14 9V3z"/></svg></div>
      <b>Getting started</b><span>Scan your first file in three steps.</span></a>
    <a class="c" href="#faq"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"/></svg></div>
      <b>FAQ</b><span>Scores, false alarms, privacy and accounts.</span></a>
    <a class="c" href="{{ repo }}/issues/new" target="_blank" rel="noopener"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 9v4M12 17h.01"/><circle cx="12" cy="12" r="9"/></svg></div>
      <b>Report a problem</b><span>Open an issue on GitHub. Include the system info below.</span></a>
  </div>

  <h2 id="start">Getting started</h2>
  <div class="box steps">
    <div class="step"><span class="n">1</span><b>Pick a scan type</b><span>Quick for structure only, Standard for pixel (LSB) hiding, Deep for every layer.</span></div>
    <div class="step"><span class="n">2</span><b>Add evidence</b><span>Choose or drop images or a .pcap / .pcapng on the <a href="/">Scan</a> page, or sweep a folder.</span></div>
    <div class="step"><span class="n">3</span><b>Review the report</b><span>Each file gets a report with every layer's result. Escalate or dismiss it; it is logged under your name.</span></div>
  </div>

  <h2>Scan types</h2>
  <div class="box"><table>
    <thead><tr><th>Type</th><th>Runs</th><th>Finds</th><th>Speed</th></tr></thead>
    <tbody>
      <tr><td><b>Quick</b></td><td>Structural (Layer 1)</td><td>Data after the image end, hidden or oversized chunks, damaged files</td><td>Instant</td></tr>
      <tr><td><b>Standard</b></td><td>+ chi-square, RS, SPA (Layer 2)</td><td>Hiding in the pixels' least significant bits</td><td>~1 s per image</td></tr>
      <tr><td><b>Deep</b></td><td>+ ML model (Layer 3)</td><td>Everything above plus the trained classifier</td><td>Slowest</td></tr>
    </tbody></table></div>

  <h2>Reading a report</h2>
  <div class="row2">
    <div class="box"><table><tbody>
      <tr><td><span class="tier high">HIGH</span></td><td>Strong evidence of hidden data. Review first.</td></tr>
      <tr><td><span class="tier medium">MEDIUM</span></td><td>One weaker signal. Worth a look.</td></tr>
      <tr><td><span class="tier low">LOW</span></td><td>No layer fired, among the layers that ran.</td></tr>
    </tbody></table></div>
    <div class="box"><table><tbody>
      <tr><td><b>2 / 5</b></td><td>Layers that flagged the file, out of layers that ran.</td></tr>
      <tr><td><b>Fires above</b></td><td>The score a layer must pass; set so it fires on about 1% of clean images.</td></tr>
      <tr><td><b>Not run</b></td><td>Skipped by a lighter scan type. Use Rescan to run it.</td></tr>
    </tbody></table></div>
  </div>

  <h2 id="faq">Frequently asked questions</h2>
  <div class="box">
    <details open><summary>Does anything leave my computer?</summary><p>No. The scan page runs on this computer and only accepts connections from it. Files are analysed locally and copied into the case folder as working copies; nothing is uploaded anywhere.</p></details>
    <details><summary>Why was a clean image flagged?</summary><p>Each layer is tuned to fire on about 1% of clean images, so a few false alarms are expected, more often on photos unlike the ones the thresholds were set on. That is why every result shows which layer fired and by how much, and why an analyst decides.</p></details>
    <details><summary>Why did a Quick scan say LOW when the file hides data?</summary><p>Quick only checks the file's structure. Hiding in the pixels needs Standard or Deep. Open the report and press <b>Rescan</b> or <b>Run them now</b>.</p></details>
    <details><summary>Why only PNG?</summary><p>The statistical layers measure exact pixel values, which PNG keeps losslessly. JPEG and other formats are refused rather than converted, because converting would destroy the evidence.</p></details>
    <details><summary>Can it see inside HTTPS or other encrypted traffic?</summary><p>No. Images are carved from unencrypted HTTP, SMTP, FTP and SMB, or found by signature. Encrypted sessions need decryption before NetSteg can see their files.</p></details>
    <details><summary>How long does a folder sweep take?</summary><p>Quick sweeps are fast. Deep takes about a second per image, so start with one folder such as <code>~/Downloads</code>. System and app folders and images under 64×64 are skipped unless you include them.</p></details>
    <details><summary>I forgot my password.</summary><p>An administrator can set a new one from the terminal: <code>netsteg users add &lt;your name&gt;</code> replaces the password of an existing account.</p></details>
    <details><summary>Where are scans, decisions and the audit log kept?</summary><p>In the case folder (<code>{{ work }}</code>): working copies in <code>artifacts/</code>, results in <code>triage.jsonl</code>, decisions in <code>decisions.json</code> and every action in <code>audit.jsonl</code>.</p></details>
  </div>

  <h2>Keyboard shortcuts (All results)</h2>
  <div class="box"><table><tbody>
    <tr><td><kbd>↑</kbd> <kbd>↓</kbd></td><td>Move between files</td></tr>
    <tr><td><kbd>E</kbd> / <kbd>D</kbd></td><td>Escalate / dismiss the open file</td></tr>
    <tr><td><kbd>Esc</kbd></td><td>Close the side panel</td></tr>
  </tbody></table></div>

  <h2>System info</h2>
  <div class="box"><pre class="sys" id="sys">{{ sysinfo }}</pre>
    <div style="padding:0 1rem 1rem;display:flex;gap:.5rem"><button class="btn" type="button" id="copy">Copy</button>
      <a class="btn outline" href="{{ repo }}/issues/new" target="_blank" rel="noopener">Report a problem on GitHub</a></div></div>
  <p class="muted" style="font-size:.8rem">NetSteg-Triage is the M.S. Cybersecurity capstone of Group 6 · <a href="{{ repo }}" target="_blank" rel="noopener">Source on GitHub</a></p>
</main>
""" + _FOOTER + r"""
<script>
document.getElementById('copy').addEventListener('click', function () {
  var t = document.getElementById('sys').textContent, b = this;
  (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(function () { b.textContent = 'Copied'; },
    function () { var r = document.createRange(); r.selectNodeContents(document.getElementById('sys'));
      var s = getSelection(); s.removeAllRanges(); s.addRange(r); b.textContent = 'Selected: press Cmd/Ctrl+C'; });
});
</script>
</body></html>
"""


def pretty_flag(flag: str) -> str:
    """lsb_payload_detected -> LSB payload detected"""
    words = flag.replace("_", " ").split()
    words = [w.upper() if w.lower() in ("lsb", "iend", "crc", "png", "ml", "rs", "spa") else w for w in words]
    return (words[0][:1].upper() + words[0][1:] + (" " + " ".join(words[1:]) if len(words) > 1 else "")) if words else flag


def file_hashes(path: str | Path) -> dict:
    try:
        data = Path(path).read_bytes()
    except OSError:                       # file moved or deleted after the scan
        return {"md5": "file missing", "sha1": "file missing"}
    # Identifiers for matching other tools' records, not security (and allowed on FIPS-mode Python).
    return {"md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest()}


def render(template: str, **ctx) -> str:
    ctx.setdefault("logo", _LOGO)
    ctx.setdefault("theme_switch", THEME_SWITCH)
    ctx.setdefault("q", "")
    ctx.setdefault("hero_logo", logo(76))
    ctx.setdefault("repo", REPO_URL)
    ctx.setdefault("describe", "")
    from netsteg import __version__
    ctx.setdefault("version", __version__)
    ctx.setdefault("user", None)
    ctx.setdefault("can_setup", False)
    ctx.setdefault("user_mfa", False)
    ctx.setdefault("active", "")
    ctx.setdefault("is_admin", True)             # the portal passes False for analysts when accounts exist
    ctx.setdefault("audit_head", None)           # newest audit link, shown in the footer as an external anchor
    from netsteg.extraction.provenance import OTHER_COPY_INVALID, OVERLAP_CAUTION
    ctx.setdefault("overlap_caution", OVERLAP_CAUTION)
    ctx.setdefault("other_copy_invalid", OTHER_COPY_INVALID)
    return _ENV.from_string(nonced(template)).render(**ctx)
