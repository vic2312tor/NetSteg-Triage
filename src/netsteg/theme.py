"""Shared look for every NetSteg page: the project logo, three themes and the switcher.

Themes are CSS variables. ``dark`` (default) follows the logo's navy, cyan and teal;
``light`` is for projectors and daylight; ``night`` (night shift) is a warm, dim
palette with little blue light for late work. The choice is stored in the browser
(``localStorage['netsteg-theme']``) and applied before the page paints, so there is
no flash. With no choice saved, the operating system's light/dark setting decides.
"""
from __future__ import annotations

import re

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
