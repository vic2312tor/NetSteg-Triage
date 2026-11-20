"""Shared look for every NetSteg page: the project logo, three themes and the switcher.

Themes are CSS variables. ``dark`` (default) follows the logo's navy, cyan and teal;
``light`` is for projectors and daylight; ``night`` (night shift) is a warm, dim
palette with little blue light for late work. The choice is stored in the browser
(``localStorage['netsteg-theme']``) and applied before the page paints, so there is
no flash. With no choice saved, the operating system's light/dark setting decides.
"""
from __future__ import annotations

import re
import secrets

# Content-Security-Policy nonces. Every inline <script> NetSteg writes carries nonce="NONCE_MARK"; the portal
# swaps the mark for a fresh random nonce in each HTML response and names that nonce in the CSP header, so
# only NetSteg's own scripts run. The mark is random per process, so text from evidence (file names, URIs)
# cannot know it in advance; and evidence text is HTML-escaped anyway. A report saved to disk drops the mark.
NONCE_MARK = "nsn-" + secrets.token_hex(16)
NONCE_ATTR = f' nonce="{NONCE_MARK}"'
_SCRIPT_TAG = re.compile(r"<script(?=[\s>])(?![^>]*\bnonce=)", re.I)


def nonced(html: str) -> str:
    """Give every <script> tag in trusted template text the nonce mark."""
    return _SCRIPT_TAG.sub("<script" + NONCE_ATTR, html)

# docs/assets/logo.svg, inlined (gradient ids prefixed so several copies can share a page).
LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" role="img" aria-label="NetSteg-Triage logo">
  <defs>
    <linearGradient id="nsl-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#0B1F3A"/><stop offset="1" stop-color="#132B4F"/>
    </linearGradient>
    <linearGradient id="nsl-ring" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#22D3EE"/><stop offset="1" stop-color="#14B8A6"/>
    </linearGradient>
    <clipPath id="nsl-lens"><circle cx="112" cy="112" r="58"/></clipPath>
  </defs>
  <rect width="256" height="256" rx="56" fill="url(#nsl-bg)"/>
  <g fill="#14B8A6" opacity="0.35">
    <rect x="28" y="206" width="22" height="10" rx="3"/><rect x="58" y="206" width="34" height="10" rx="3"/>
    <rect x="100" y="206" width="16" height="10" rx="3"/><rect x="124" y="206" width="28" height="10" rx="3"/>
  </g>
  <g fill="#1E3A5F">
    <rect x="62" y="62" width="22" height="22" rx="4"/><rect x="88" y="62" width="22" height="22" rx="4"/><rect x="114" y="62" width="22" height="22" rx="4"/><rect x="140" y="62" width="22" height="22" rx="4"/>
    <rect x="62" y="88" width="22" height="22" rx="4"/><rect x="88" y="88" width="22" height="22" rx="4"/><rect x="114" y="88" width="22" height="22" rx="4"/><rect x="140" y="88" width="22" height="22" rx="4"/>
    <rect x="62" y="114" width="22" height="22" rx="4"/><rect x="88" y="114" width="22" height="22" rx="4"/><rect x="114" y="114" width="22" height="22" rx="4"/><rect x="140" y="114" width="22" height="22" rx="4"/>
    <rect x="62" y="140" width="22" height="22" rx="4"/><rect x="88" y="140" width="22" height="22" rx="4"/><rect x="114" y="140" width="22" height="22" rx="4"/><rect x="140" y="140" width="22" height="22" rx="4"/>
  </g>
  <g clip-path="url(#nsl-lens)">
    <circle cx="112" cy="112" r="58" fill="#0E2A47"/>
    <g fill="#14B8A6">
      <rect x="62" y="62" width="22" height="22" rx="4" opacity=".55"/><rect x="88" y="62" width="22" height="22" rx="4" opacity=".8"/><rect x="114" y="62" width="22" height="22" rx="4" opacity=".6"/><rect x="140" y="62" width="22" height="22" rx="4" opacity=".4"/>
      <rect x="62" y="88" width="22" height="22" rx="4" opacity=".7"/><rect x="88" y="88" width="22" height="22" rx="4" opacity=".5"/><rect x="140" y="88" width="22" height="22" rx="4" opacity=".75"/>
      <rect x="62" y="114" width="22" height="22" rx="4" opacity=".45"/><rect x="88" y="114" width="22" height="22" rx="4" opacity=".85"/><rect x="114" y="114" width="22" height="22" rx="4" opacity=".55"/><rect x="140" y="114" width="22" height="22" rx="4" opacity=".6"/>
      <rect x="62" y="140" width="22" height="22" rx="4" opacity=".6"/><rect x="88" y="140" width="22" height="22" rx="4" opacity=".4"/><rect x="114" y="140" width="22" height="22" rx="4" opacity=".7"/><rect x="140" y="140" width="22" height="22" rx="4" opacity=".5"/>
    </g>
    <rect x="114" y="88" width="22" height="22" rx="4" fill="#F59E0B"/>
  </g>
  <circle cx="112" cy="112" r="58" fill="none" stroke="url(#nsl-ring)" stroke-width="12"/>
  <line x1="155" y1="155" x2="204" y2="204" stroke="url(#nsl-ring)" stroke-width="18" stroke-linecap="round"/>
  <g fill="#F59E0B"><rect x="196" y="40" width="30" height="7" rx="3.5"/></g>
  <g fill="#7DD3FC" opacity=".7"><rect x="204" y="54" width="22" height="7" rx="3.5"/><rect x="212" y="68" width="14" height="7" rx="3.5"/></g>
</svg>"""

THEME_CSS = r"""
:root, [data-theme="dark"] {
  color-scheme: dark;
  --bg:#0a1220; --surface:#101b2e; --surface-2:#0c1627; --panel:#0e192b; --hover:#132138;
  --border:#1c2a42; --border-2:#2a3b58; --border-3:#3b5075; --topbar:rgba(9,16,29,.88); --input:#122036;
  --text:#e8eef7; --text-2:#c3cfe0; --muted:#8a9ab4;
  --accent:#22d3ee; --accent-2:#14b8a6; --accent-rgb:34 211 238; --on-accent:#03201d;
  --high:#f05252; --high-rgb:240 82 82; --high-text:#ff9a9a;
  --med:#f59e0b; --med-rgb:245 158 11; --med-text:#fbbf5a;
  --low:#22c55e; --low-rgb:34 197 94; --low-text:#5ee38f;
  --warn-text:#fcd34d; --chip:#17243a; --check-1:#162238; --check-2:#101a2c; --shadow-rgb:0 0 0;
}
[data-theme="light"] {
  color-scheme: light;
  --bg:#f4f7fb; --surface:#ffffff; --surface-2:#f1f5f9; --panel:#ffffff; --hover:#eef4fa;
  --border:#e2e8f0; --border-2:#cbd5e1; --border-3:#94a3b8; --topbar:rgba(255,255,255,.92); --input:#ffffff;
  --text:#0f172a; --text-2:#334155; --muted:#5b6b84;
  --accent:#0e7490; --accent-2:#0f766e; --accent-rgb:14 116 144; --on-accent:#ffffff;
  --high:#dc2626; --high-rgb:220 38 38; --high-text:#b91c1c;
  --med:#d97706; --med-rgb:217 119 6; --med-text:#b45309;
  --low:#16a34a; --low-rgb:22 163 74; --low-text:#15803d;
  --warn-text:#92400e; --chip:#eef2f7; --check-1:#e8edf5; --check-2:#f8fafc; --shadow-rgb:15 23 42;
}
[data-theme="night"] {
  color-scheme: dark;
  --bg:#15100a; --surface:#1e170f; --surface-2:#19130c; --panel:#1b150e; --hover:#251d13;
  --border:#2f2519; --border-2:#3f3222; --border-3:#5a4730; --topbar:rgba(21,16,10,.9); --input:#211a11;
  --text:#f1e3cc; --text-2:#dcc8a8; --muted:#a8916f;
  --accent:#f0a453; --accent-2:#dd8a36; --accent-rgb:240 164 83; --on-accent:#1a1005;
  --high:#ef7b5c; --high-rgb:239 123 92; --high-text:#ffb39c;
  --med:#e9b44c; --med-rgb:233 180 76; --med-text:#f3cd7d;
  --low:#a3c46f; --low-rgb:163 196 111; --low-text:#c2dc96;
  --warn-text:#f3cd7d; --chip:#271f15; --check-1:#241c12; --check-2:#1b150e; --shadow-rgb:0 0 0;
}
.theme-switch { display:inline-flex; border:1px solid var(--border-2); border-radius:8px; overflow:hidden; background:var(--surface-2); }
.theme-switch button { display:grid; place-items:center; width:32px; height:30px; background:none; border:0; color:var(--muted); cursor:pointer; }
.theme-switch button + button { border-left:1px solid var(--border-2); }
.theme-switch button:hover { color:var(--text); }
.theme-switch button[aria-pressed="true"] { background:rgb(var(--accent-rgb) / .14); color:var(--accent); }
.theme-switch svg { width:15px; height:15px; }
.ns-logo { display:block; }
"""

# Runs in <head> before the body paints.
THEME_HEAD = """<script>(function(){var t=null;try{t=localStorage.getItem('netsteg-theme');}catch(e){}
if(!t){t=(window.matchMedia&&matchMedia('(prefers-color-scheme: light)').matches)?'light':'dark';}
document.documentElement.setAttribute('data-theme',t);})();</script>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">"""

THEME_SWITCH = """<div class="theme-switch" role="group" aria-label="Theme">
  <button type="button" data-theme-set="dark" title="Dark" aria-label="Dark theme"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg></button>
  <button type="button" data-theme-set="light" title="Light" aria-label="Light theme"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button>
  <button type="button" data-theme-set="night" title="Night shift (warm, less blue light)" aria-label="Night shift theme"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 18a5 5 0 0 0-10 0"/><path d="M12 2v7M4.2 10.2l1.4 1.4M1 18h2M21 18h2M18.4 11.6l1.4-1.4M23 22H1M8 6l4-4 4 4"/></svg></button>
</div>
<script>(function(){function mark(){var t=document.documentElement.getAttribute('data-theme');
document.querySelectorAll('[data-theme-set]').forEach(function(b){b.setAttribute('aria-pressed',b.getAttribute('data-theme-set')===t?'true':'false');});}
document.querySelectorAll('[data-theme-set]').forEach(function(b){b.addEventListener('click',function(){var t=b.getAttribute('data-theme-set');
document.documentElement.setAttribute('data-theme',t);try{localStorage.setItem('netsteg-theme',t);}catch(e){}mark();});});mark();})();</script>"""


def logo(size: int = 28, cls: str = "ns-logo") -> str:
    """The project logo as inline SVG at ``size`` pixels."""
    return LOGO_SVG.replace("<svg ", f'<svg width="{size}" height="{size}" class="{cls}" ', 1)


# ---- Header menus: the app menu opens from the logo, the account menu from the user's name.
# Jinja snippets; context: logo, active, user, user_mfa, can_setup, repo.
_I = {
    "scan": '<path d="M4 7V5a1 1 0 0 1 1-1h2M17 4h2a1 1 0 0 1 1 1v2M20 17v2a1 1 0 0 1-1 1h-2M7 20H5a1 1 0 0 1-1-1v-2"/><path d="M4 12h16"/>',
    "list": '<path d="M8 6h12M8 12h12M8 18h12"/><circle cx="4" cy="6" r="1"/><circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/>',
    "net": '<circle cx="5" cy="12" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M7.3 11l9.3-4M7.3 13l9.3 4"/>',
    "case": '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
    "eval": '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    "help": '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17.5v.01"/>',
    "code": '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M14 5l-4 14"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/>',
    "shield": '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "out": '<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H4"/>',
    "chev": '<path d="M6 9l6 6 6-6"/>',
    "download": '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
}


def icon(name: str) -> str:
    return ('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{_I[name]}</svg>')


_APP_ITEMS = [("/", "home", "scan", "Scan", "Images, captures or a whole folder"),
              ("/dashboard", "dash", "list", "All results", "Ranked list of everything scanned"),
              ("/network", "net", "net", "Network view", "Who sent which image to whom"),
              ("/case", "case", "case", "Case report", "Printable summary with audit trail"),
              ("/evaluation", "eval", "eval", "Evaluation", "Research questions and measured accuracy"),
              ("/downloads", "downloads", "download", "Download and versions", "Install on another computer, release history")]

APP_MENU = ('<details class="hmenu appmenu"><summary class="logo" aria-label="NetSteg menu">{{ logo|safe }}<span>NetSteg</span>'
            + icon("chev").replace("<svg", '<svg class="chev"') + '</summary>\n<div class="menu" role="menu">\n'
            + "".join(f'<a role="menuitem" class="mi {{{{ \'on\' if active == \'{k}\' else \'\' }}}}" href="{h}">{icon(i)}'
                      f'<span><b>{t}</b><small>{d}</small></span></a>\n' for h, k, i, t, d in _APP_ITEMS)
            + '<div class="msep"></div>'
            + f'<a role="menuitem" class="mi {{{{ \'on\' if active == \'support\' else \'\' }}}}" href="/support">{icon("help")}<span><b>Support</b><small>Getting started, FAQ, report a problem</small></span></a>'
            + f'<a role="menuitem" class="mi" href="{{{{ repo }}}}" target="_blank" rel="noopener">{icon("code")}<span><b>Source on GitHub</b><small>vic2312tor/NetSteg-Triage</small></span></a>'
            + '</div></details>')

USER_MENU = ('{% if user %}<details class="hmenu usermenu"><summary aria-label="Account menu"><span class="avatar">{{ user[0] }}</span>'
             '<span class="uname">{{ user }}</span>' + icon("chev").replace("<svg", '<svg class="chev"') + '</summary>\n'
             '<div class="menu right" role="menu"><div class="uhead"><span class="avatar lg">{{ user[0] }}</span><div><b>{{ user }}</b>'
             '<small>{% if user_mfa %}Two-factor sign-in on{% else %}Password only{% endif %}</small></div></div>\n'
             f'<a role="menuitem" class="mi {{{{ \'on\' if active == \'account\' else \'\' }}}}" href="/account">{icon("user")}<span><b>Manage account</b></span></a>\n'
             f'<a role="menuitem" class="mi" href="/account#security">{icon("key")}<span><b>Change password</b></span></a>\n'
             f'<a role="menuitem" class="mi" href="/account#mfa">{icon("shield")}<span><b>{{% if user_mfa %}}Two-factor sign-in{{% else %}}Add MFA{{% endif %}}</b>'
             '{% if user_mfa %}<em class="pill ok">On</em>{% else %}<em class="pill">Recommended</em>{% endif %}</span></a>\n'
             f'<a role="menuitem" class="mi" href="/account#activity">{icon("clock")}<span><b>My activity</b></span></a>\n'
             '<div class="msep"></div><form method="post" action="/logout"><button role="menuitem" class="mi danger" type="submit">'
             + icon("out") + '<span><b>Sign out</b></span></button></form></div></details>'
             '{% elif can_setup %}<a class="btn outline" href="/setup">Set up sign-in</a>{% endif %}')

MENU_CSS = """
.hmenu { position:relative; } .hmenu > summary { list-style:none; cursor:pointer; user-select:none; }
.hmenu > summary::-webkit-details-marker { display:none; }
.hmenu > summary svg.chev { width:14px !important; height:14px !important; color:var(--muted); transition:transform .15s; }
.hmenu[open] > summary .chev { transform:rotate(180deg); }
.appmenu > summary { display:flex; align-items:center; gap:.5rem; font-weight:700; color:var(--text); padding:.3rem .5rem .3rem .3rem;
  margin-left:-.3rem; border-radius:8px; }
.appmenu > summary:hover, .appmenu[open] > summary, .usermenu > summary:hover, .usermenu[open] > summary { background:var(--surface-2); }
.usermenu > summary { display:flex; align-items:center; gap:.45rem; padding:.25rem .45rem .25rem .25rem; border-radius:999px; font-size:.85rem; color:var(--text); }
.menu { position:absolute; top:calc(100% + 8px); left:0; z-index:50; min-width:300px; background:var(--surface); border:1px solid var(--border-2);
  border-radius:12px; padding:.4rem; box-shadow:0 18px 40px rgb(var(--shadow-rgb) / .22); animation:menuIn .12s ease-out; }
.menu.right { left:auto; right:0; min-width:270px; }
@keyframes menuIn { from { opacity:0; transform:translateY(-4px); } to { opacity:1; transform:none; } }
@media (prefers-reduced-motion: reduce) { .menu { animation:none; } }
.mi { display:flex; gap:.7rem; align-items:center; width:100%; padding:.55rem .65rem; border-radius:8px; color:var(--text); text-align:left;
  background:none; border:0; font:inherit; font-size:.86rem; cursor:pointer; text-decoration:none !important; }
.hmenu .mi, .hmenu .mi:hover { color:var(--text); }
.mi > svg { width:18px; height:18px; flex:none; color:var(--muted); }
.mi span { display:flex; flex-direction:column; flex:1; } .mi b { font-weight:600; } .mi small { color:var(--muted); font-size:.75rem; margin-top:.05rem; }
.usermenu .mi span { flex-direction:row; align-items:center; justify-content:space-between; gap:.6rem; }
.mi:hover, .mi:focus-visible { background:var(--surface-2); outline:none; } .mi:hover > svg { color:var(--accent); }
.mi.on { background:rgb(var(--accent-rgb) / .1); } .mi.on > svg, .mi.on b { color:var(--accent); }
.mi.danger:hover, .mi.danger:hover > svg { color:var(--high-text); }
.msep { height:1px; background:var(--border); margin:.35rem .3rem; }
.menu form { margin:0; }
.uhead { display:flex; gap:.7rem; align-items:center; padding:.6rem .65rem .7rem; border-bottom:1px solid var(--border); margin-bottom:.35rem; }
.uhead b { display:block; } .uhead small { color:var(--muted); font-size:.75rem; }
.avatar.lg { width:38px; height:38px; font-size:1rem; }
.pill { font-style:normal; font-size:.64rem; font-weight:700; letter-spacing:.05em; text-transform:uppercase; padding:.12rem .45rem; border-radius:999px;
  background:rgb(var(--med-rgb) / .15); color:var(--med-text); }
.pill.ok { background:rgb(var(--low-rgb) / .15); color:var(--low); }
@media (max-width:700px) { .usermenu .uname { display:none; } .appmenu > summary span { display:none; } }
"""

MENU_JS = """<script>
(function () {
  var menus = document.querySelectorAll('details.hmenu');
  document.addEventListener('click', function (e) {
    menus.forEach(function (m) { if (m.open && !m.contains(e.target)) m.open = false; });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') menus.forEach(function (m) { if (m.open) { m.open = false; m.querySelector('summary').focus(); } });
  });
  menus.forEach(function (m) { m.addEventListener('toggle', function () {
    if (m.open) menus.forEach(function (o) { if (o !== m) o.open = false; });
  }); });
  // Buttons that once had onclick="" (inline handlers are blocked by the Content-Security-Policy):
  // data-print prints the page, data-click="id" clicks the element with that id.
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('[data-print],[data-click]');
    if (!b) return;
    if (b.hasAttribute('data-print')) { window.print(); return; }
    var t = document.getElementById(b.getAttribute('data-click'));
    if (t) t.click();
  });
})();
</script>"""


# ---- NetSteg Assistant widget (offline; talks only to /api/assistant on this computer)
ASSISTANT_WIDGET = r"""
<style>
.nsa-fab { position:fixed; right:22px; bottom:22px; z-index:60; display:flex; align-items:center; gap:.55rem; padding:.7rem 1.05rem .7rem .8rem;
  border-radius:999px; border:1px solid rgb(var(--accent-rgb) / .5); background:var(--accent-2); color:var(--on-accent); font:inherit; font-weight:700;
  font-size:.88rem; cursor:pointer; box-shadow:0 10px 28px rgb(var(--shadow-rgb) / .28); transition:transform .15s; }
.nsa-fab:hover { transform:translateY(-2px); } .nsa-fab svg { width:20px; height:20px; }
.nsa-fab kbd { font:inherit; font-size:.68rem; font-weight:600; opacity:.75; border:1px solid currentColor; border-radius:4px; padding:0 .3rem; }
.nsa { position:fixed; right:22px; bottom:22px; z-index:61; width:min(410px, calc(100vw - 32px)); height:min(600px, calc(100vh - 100px));
  display:flex; flex-direction:column; background:var(--surface); border:1px solid var(--border-2); border-radius:16px; overflow:hidden;
  box-shadow:0 24px 60px rgb(var(--shadow-rgb) / .32); animation:nsaIn .16s ease-out; }
@keyframes nsaIn { from { opacity:0; transform:translateY(10px) scale(.98); } to { opacity:1; transform:none; } }
@media (prefers-reduced-motion: reduce) { .nsa { animation:none; } .nsa-fab { transition:none; } }
.nsa header { display:flex; align-items:center; gap:.65rem; padding:.8rem .9rem; border-bottom:1px solid var(--border);
  background:linear-gradient(135deg, rgb(var(--accent-rgb) / .12), transparent 70%); }
.nsa header .ic { width:34px; height:34px; border-radius:10px; display:grid; place-items:center; background:var(--accent-2); color:var(--on-accent); }
.nsa header .ic svg { width:19px; height:19px; } .nsa header b { display:block; font-size:.95rem; }
.nsa header small { color:var(--muted); font-size:.74rem; display:flex; align-items:center; gap:.3rem; }
.nsa header small i { width:7px; height:7px; border-radius:50%; background:var(--low); display:inline-block; }
.nsa header .sp { flex:1; }
.nsa header button { background:none; border:0; color:var(--muted); cursor:pointer; padding:.35rem; border-radius:6px; font:inherit; font-size:.75rem; }
.nsa header button:hover { background:var(--surface-2); color:var(--text); } .nsa header button svg { width:18px; height:18px; display:block; }
.nsa .log { flex:1; overflow-y:auto; padding:1rem .9rem; display:flex; flex-direction:column; gap:.75rem; scroll-behavior:smooth; }
.nsa .msg { max-width:92%; font-size:.86rem; line-height:1.5; padding:.6rem .8rem; border-radius:12px; overflow-wrap:anywhere; }
.nsa .msg.bot { background:var(--surface-2); border:1px solid var(--border); border-top-left-radius:4px; align-self:flex-start; color:var(--text); }
.nsa .msg.me { background:var(--accent-2); color:var(--on-accent); border-top-right-radius:4px; align-self:flex-end; }
.nsa .msg p { margin:0 0 .4rem; } .nsa .msg p:last-child { margin:0; }
.nsa .msg ul { margin:.2rem 0 .45rem; padding-left:1.1rem; } .nsa .msg li { margin:.15rem 0; }
.nsa .msg code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.8em; background:rgb(var(--accent-rgb) / .12); padding:.05rem .3rem; border-radius:4px; }
.nsa .links { display:flex; flex-wrap:wrap; gap:.35rem; margin-top:.5rem; }
.nsa .links a { font-size:.76rem; font-weight:600; border:1px solid rgb(var(--accent-rgb) / .45); color:var(--accent); border-radius:999px; padding:.18rem .6rem; }
.nsa .links a:hover { background:rgb(var(--accent-rgb) / .1); text-decoration:none; }
.nsa .typing span { display:inline-block; width:6px; height:6px; margin-right:3px; border-radius:50%; background:var(--muted); animation:nsaDot 1s infinite; }
.nsa .typing span:nth-child(2) { animation-delay:.15s; } .nsa .typing span:nth-child(3) { animation-delay:.3s; }
@keyframes nsaDot { 0%, 80%, 100% { opacity:.25; } 40% { opacity:1; } }
.nsa .chips { display:flex; gap:.4rem; flex-wrap:wrap; padding:0 .9rem .6rem; }
.nsa .chips button { font:inherit; font-size:.76rem; border:1px solid var(--border-2); background:var(--surface); color:var(--text-2); border-radius:999px;
  padding:.28rem .65rem; cursor:pointer; } .nsa .chips button:hover { border-color:var(--accent); color:var(--accent); }
.nsa form { display:flex; gap:.5rem; padding:.7rem .8rem; border-top:1px solid var(--border); background:var(--surface); }
.nsa form input { flex:1; padding:.6rem .75rem; border-radius:10px; border:1px solid var(--border-2); background:var(--input); color:var(--text); font:inherit; font-size:.88rem; }
.nsa form input:focus { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px rgb(var(--accent-rgb) / .15); }
.nsa form button { width:40px; border-radius:10px; border:0; background:var(--accent-2); color:var(--on-accent); cursor:pointer; display:grid; place-items:center; }
.nsa form button svg { width:18px; height:18px; }
.nsa .aisw { display:flex; align-items:center; gap:.4rem; font-size:.72rem; font-weight:700; color:var(--muted); cursor:pointer; padding:.25rem .4rem; border-radius:999px; }
.nsa .aisw input { position:absolute; opacity:0; width:0; height:0; }
.nsa .aisw .tg { width:30px; height:17px; border-radius:999px; background:var(--border-3); position:relative; transition:background .15s; }
.nsa .aisw .tg::after { content:""; position:absolute; top:2px; left:2px; width:13px; height:13px; border-radius:50%; background:#fff; transition:transform .15s; }
.nsa .aisw input:checked + .tg { background:var(--accent-2); } .nsa .aisw input:checked + .tg::after { transform:translateX(13px); }
.nsa .aisw input:focus-visible + .tg { outline:2px solid var(--accent); outline-offset:2px; }
.nsa .tag { display:block; font-size:.64rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase; color:var(--muted); margin-top:.45rem; }
.nsa .tag.ai { color:var(--accent); }
.nsa .notice { font-size:.74rem; color:var(--text-2); background:rgb(var(--med-rgb) / .1); border:1px solid rgb(var(--med-rgb) / .35); border-radius:10px; padding:.5rem .65rem; }
.nsa .foot { font-size:.68rem; color:var(--muted); text-align:center; padding:0 .8rem .55rem; }
@media print { .nsa, .nsa-fab { display:none !important; } }
</style>
<button class="nsa-fab" id="nsaFab" type="button" aria-label="Open the NetSteg assistant" aria-controls="nsa">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/><path d="M9 10h.01M12 10h.01M15 10h.01"/></svg>
  Ask NetSteg <kbd id="nsaKey">Ctrl J</kbd></button>
<section class="nsa" id="nsa" role="dialog" aria-label="NetSteg assistant" hidden>
  <header><span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5M9 11h4M11 9v4"/></svg></span>
    <div><b>NetSteg Assistant</b><small id="nsaMode"><i></i>Offline · answers from this session's evidence</small></div><span class="sp"></span>
    <label class="aisw" id="nsaAiSw" hidden title=""><input type="checkbox" id="nsaAi"><span class="tg"></span>AI</label>
    <button type="button" id="nsaClear" title="Clear conversation">Clear</button>
    <button type="button" id="nsaClose" aria-label="Close"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg></button></header>
  <div class="log" id="nsaLog" aria-live="polite"></div>
  <div class="chips" id="nsaChips"></div>
  <form id="nsaForm" autocomplete="off"><input id="nsaIn" maxlength="500" placeholder="Ask about a file, the network, a layer…" aria-label="Question">
    <button type="submit" aria-label="Send"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button></form>
  <div class="foot" id="nsaFoot">No AI service and no internet: every answer is built from data on this computer.</div>
</section>
<script>
(function () {
  var fab = document.getElementById('nsaFab'), box = document.getElementById('nsa'), log = document.getElementById('nsaLog'),
      chips = document.getElementById('nsaChips'), form = document.getElementById('nsaForm'), inp = document.getElementById('nsaIn');
  if (!fab) return;
  if (/Mac|iPhone|iPad/.test(navigator.platform)) document.getElementById('nsaKey').textContent = '⌘J';
  var m = location.pathname.match(/^\/file\/([0-9a-f]{64})/), SHA = m ? m[1] : null, KEY = 'netsteg:assistant';
  var hist = []; try { hist = JSON.parse(sessionStorage.getItem(KEY) || '[]'); } catch (e) {}
  var AI = null, aiOn = false, sw = document.getElementById('nsaAi');
  try { aiOn = localStorage.getItem('netsteg:ai') !== 'off'; } catch (e) { aiOn = true; }
  function mode() {
    var on = AI && aiOn, m = document.getElementById('nsaMode'), f = document.getElementById('nsaFoot');
    m.innerHTML = on ? '<i></i>AI · ' + esc(AI.model) + (AI.local ? ' on this computer' : ' via ' + esc(AI.host)) : "<i></i>Offline · answers from this session's evidence";
    f.textContent = on ? (AI.local ? 'The model runs on this computer. Answers are written from the evidence NetSteg finds.'
        : 'AI mode sends your question and a text summary of the findings to ' + AI.host + (AI.redact ? ' (IPs and file names masked)' : '') + '. Images, payloads and accounts never leave.')
      : 'No AI service and no internet: every answer is built from data on this computer.';
  }
  fetch('/api/assistant').then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
    if (!d || !d.ai) return;
    AI = d.ai; sw.checked = aiOn; var l = document.getElementById('nsaAiSw'); l.hidden = false;
    l.title = 'Use ' + AI.model + (AI.local ? ' (on this computer)' : ' at ' + AI.host) + ' to write answers'; mode();
  }).catch(function () {});
  sw.addEventListener('change', function () {
    aiOn = sw.checked; try { localStorage.setItem('netsteg:ai', aiOn ? 'on' : 'off'); } catch (e) {} mode();
    if (aiOn && AI && !AI.local) add('notice', 'AI mode is on. Your questions and a text summary of the findings (file names, scores, addresses' +
      (AI.redact ? ', masked' : '') + ') are sent to ' + AI.host + '. Images, payload bytes, hashes and account data are never sent. Switch off for fully offline answers.');
  });
  function save() { try { sessionStorage.setItem(KEY, JSON.stringify(hist.slice(-40))); } catch (e) {} }
  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function md(t) {
    var out = '', list = false;
    esc(t).split('\n').forEach(function (line) {
      line = line.replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`(.+?)`/g, '<code>$1</code>');
      if (/^- /.test(line)) { if (!list) { out += '<ul>'; list = true; } out += '<li>' + line.slice(2) + '</li>'; }
      else { if (list) { out += '</ul>'; list = false; } if (line.trim()) out += '<p>' + line + '</p>'; }
    });
    return out + (list ? '</ul>' : '');
  }
  function add(role, text, links) {
    var d = document.createElement('div'); d.className = 'msg ' + role;
    d.innerHTML = role === 'me' || role === 'notice' ? esc(text) : md(text);
    if (links && links.length) {
      var l = document.createElement('div'); l.className = 'links';
      links.forEach(function (k) { if (!/^\/(?!\/)/.test(k.href)) return; var a = document.createElement('a'); a.href = k.href; a.textContent = k.label; l.appendChild(a); });
      d.appendChild(l);
    }
    log.appendChild(d); log.scrollTop = role === 'bot' ? Math.max(0, d.offsetTop - log.offsetTop - 10) : log.scrollHeight; return d;
  }
  function setChips(list) {
    chips.innerHTML = '';
    (list || []).slice(0, 4).forEach(function (s) { var b = document.createElement('button'); b.type = 'button'; b.textContent = s;
      b.addEventListener('click', function () { ask(s); }); chips.appendChild(b); });
  }
  function tag(d, r) {
    var t = document.createElement('span'); t.className = 'tag' + (r.mode === 'ai' ? ' ai' : '');
    t.textContent = r.mode === 'ai' ? 'AI · ' + r.model + ' · from NetSteg evidence' : (r.note ? r.note : 'Offline · from NetSteg evidence');
    d.appendChild(t);
  }
  function ask(q) {
    q = (q || '').trim(); if (!q) return;
    add('me', q); hist.push({ r: 'me', t: q }); save(); inp.value = ''; setChips([]);
    var t = document.createElement('div'); t.className = 'msg bot typing'; t.innerHTML = '<span></span><span></span><span></span>'; log.appendChild(t); log.scrollTop = log.scrollHeight;
    var past = hist.slice(-7, -1).filter(function (h) { return h.r === 'me' || h.r === 'bot'; })
      .map(function (h) { return { role: h.r === 'me' ? 'user' : 'assistant', content: h.t }; });
    fetch('/api/assistant', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ q: q, sha: SHA, ai: !!(AI && aiOn), history: past }) })
      .then(function (r) { if (r.status === 401) throw new Error('auth'); return r.json(); })
      .then(function (d) { t.remove(); var m = add('bot', d.answer, d.links); if (AI) tag(m, d);
        hist.push({ r: 'bot', t: d.answer, l: d.links }); save(); setChips(d.suggest); })
      .catch(function (e) { t.remove(); add('bot', e.message === 'auth' ? 'Your session has ended. Sign in again to use the assistant.' : 'Something went wrong. Try again.'); });
  }
  function greet() {
    var hello = SHA ? "Hi! I can explain **this file**: why it was flagged, what is hidden in it and what to do next. I can also answer questions about the whole session."
                    : "Hi! I'm the NetSteg assistant. Ask me what was found, what to look at first, what left the network, how a detection layer works or how to use a feature.";
    add('bot', hello);
    setChips(SHA ? ['Why was this flagged?', 'What is hidden in it?', 'What should I look at first?', 'What is rule 2b?']
                 : ['What did you find?', 'What should I look at first?', 'Did anything leave the network?', 'How accurate is this?']);
  }
  var noticed = false;
  function open() { box.hidden = false; fab.hidden = true;
    if (AI && aiOn && !AI.local && !noticed) { try { noticed = sessionStorage.getItem('netsteg:ai-notice') === '1'; } catch (e) {} }
    if (!log.childElementCount) { if (hist.length) { hist.forEach(function (h) { add(h.r, h.t, h.l); }); log.scrollTop = log.scrollHeight; setChips(SHA ? ['Why was this flagged?', 'What is hidden in it?'] : ['What did you find?', 'What should I look at first?']); } else greet(); }
    if (AI && aiOn && !AI.local && !noticed) { noticed = true; try { sessionStorage.setItem('netsteg:ai-notice', '1'); } catch (e) {}
      add('notice', 'AI mode is on: your questions and a text summary of the findings are sent to ' + AI.host + (AI.redact ? ' (IPs and file names masked)' : '') +
        '. Images, payload bytes, hashes and account data are never sent. Use the AI switch above for fully offline answers.'); }
    setTimeout(function () { inp.focus(); }, 30); }
  function close() { box.hidden = true; fab.hidden = false; fab.focus(); }
  fab.addEventListener('click', open);
  document.getElementById('nsaClose').addEventListener('click', close);
  document.getElementById('nsaClear').addEventListener('click', function () { hist = []; save(); log.innerHTML = ''; greet(); inp.focus(); });
  form.addEventListener('submit', function (e) { e.preventDefault(); ask(inp.value); });
  document.addEventListener('keydown', function (e) {
    if ((e.metaKey || e.ctrlKey) && (e.key === 'j' || e.key === 'J')) { e.preventDefault(); box.hidden ? open() : close(); }
    else if (e.key === 'Escape' && !box.hidden) close();
  });
})();
</script>
"""

THEME_HEAD, THEME_SWITCH, MENU_JS, ASSISTANT_WIDGET = (nonced(x) for x in (THEME_HEAD, THEME_SWITCH, MENU_JS, ASSISTANT_WIDGET))
