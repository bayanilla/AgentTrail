"""Spotter's themes: one set of colours for every page it makes (the upload page, a run's page, the
report, the Explorer and its Timeline), so they always match.

Graphite is the default: VulnScope's restrained theme (warm-neutral charcoal, one muted teal accent,
flat panels, 4px corners), the same values as vulnScope and Garita. The others are vulnScope's too:
SOC Dark (navy and cyan), Olive Drab, Matrix (green on black, monospaced) and Light.

Every page carries all the themes as CSS custom properties and starts in Graphite, so it looks right
even with scripts off. A small script in the page's head then applies the theme picked before: from
``?theme=`` in the page's address, else the browser's memory of the last pick, else Graphite. The
pages of a finished run are opened in a sandbox that has no memory of its own, so the script also
adds ``?theme=`` to the links between a run's pages: the pick follows from the run's page to the
report and the Explorer."""
from __future__ import annotations

import json

DEFAULT = "graphite"
THEMES = (("graphite", "Graphite"), ("soc-dark", "SOC Dark"), ("olive-drab", "Olive Drab"),
          ("matrix", "Matrix"), ("light", "Light"))
NAMES = tuple(name for name, _ in THEMES)

# The flagged-source colours and the map's session colours on a dark canvas.
_DARK = {"t0": "#c9a544", "l1": "#d98845", "l2": "#e5534b", "l3": "#f0457a", "sweep": "#8a8d91", "recon": "#3fb8a9",
         "answered": "#7c9fd4", "tried": "#6f7276", "bad": "#ff8a7e", "ok": "#6fcf97",
         "tl-shadow": "0 1px 2px #000,0 0 4px #000", "shadow": "rgba(0,0,0,.5)", "scheme": "dark", "r": "4px"}

# bg: page; bar: header strip; panel/head: cards and their headers; ctl*: buttons and fields;
# seg: a pressed button; bg-in/halo/c-*: the map canvas (centre glow, label outline, label colours);
# tl-*: the Timeline's lines.
PALETTES: dict[str, dict[str, str]] = {
    "graphite": {**_DARK,
                 "bg": "#111214", "bar": "#0c0d0e", "panel": "#17181b", "head": "#1b1c20", "ctl": "#1e2024",
                 "ctl-line": "#3a3c41", "ctl-line-hi": "#505358", "hover": "#24262a", "seg": "#2a2c30",
                 "line": "#2b2d31", "fg": "#e6e6e3", "muted": "#a0a19d", "accent": "#45b0c2", "accent-hi": "#62c1d1",
                 "on-accent": "#0b1416", "sel": "#16292e", "link": "#7db4f5", "code": "#1e2024",
                 "bg-in": "#1b1c20", "halo": "rgba(3,6,12,.85)", "c-name": "#dcdcd8", "c-dim": "#8e8f8b",
                 "c-subnet": "#b4b5b1", "c-ring": "#777a80", "c-bright": "#ffffff", "c-glint": "#f0f0ee",
                 "tl-other": "#4d5054", "tl-guide": "#34363a", "tl-band": "#3d4046", "tl-tick": "#44464b"},
    "soc-dark": {**_DARK, "r": "6px",
                 "bg": "#020617", "bar": "#020617", "panel": "#0f172a", "head": "#1e293b", "ctl": "#0f172a",
                 "ctl-line": "#334155", "ctl-line-hi": "#475569", "hover": "#1e293b", "seg": "#1e293b",
                 "line": "#334155", "fg": "#f1f5f9", "muted": "#94a3b8", "accent": "#22d3ee", "accent-hi": "#67e8f9",
                 "on-accent": "#082f49", "sel": "#0c2a3a", "link": "#7dd3fc", "code": "#1e293b",
                 "bg-in": "#0f1c33", "halo": "rgba(2,6,23,.85)", "c-name": "#e2e8f0", "c-dim": "#94a3b8",
                 "c-subnet": "#cbd5e1", "c-ring": "#64748b", "c-bright": "#ffffff", "c-glint": "#f8fafc",
                 "tl-other": "#475569", "tl-guide": "#1e293b", "tl-band": "#334155", "tl-tick": "#334155"},
    "olive-drab": {**_DARK,
                   "bg": "#14160f", "bar": "#0f110b", "panel": "#1a1d14", "head": "#1f2218", "ctl": "#23271b",
                   "ctl-line": "#454b38", "ctl-line-hi": "#5c6349", "hover": "#2a2e20", "seg": "#2f3324",
                   "line": "#33382a", "fg": "#e8e7dc", "muted": "#a5a794", "accent": "#c2b56e", "accent-hi": "#d4c98a",
                   "on-accent": "#14160f", "sel": "#2e2d1a", "link": "#d4c98a", "code": "#23271b",
                   "bg-in": "#1f2218", "halo": "rgba(8,9,5,.85)", "c-name": "#dddccf", "c-dim": "#8f917f",
                   "c-subnet": "#b5b6a3", "c-ring": "#77796a", "c-bright": "#ffffff", "c-glint": "#f2f1e6",
                   "tl-other": "#4b4f40", "tl-guide": "#33372a", "tl-band": "#3d4233", "tl-tick": "#444838"},
    "matrix": {**_DARK,
               "bg": "#0a0f0b", "bar": "#070b08", "panel": "#0f1611", "head": "#131c15", "ctl": "#16211a",
               "ctl-line": "#2c4233", "ctl-line-hi": "#3d5c47", "hover": "#1a271e", "seg": "#1e2d23",
               "line": "#1f2e23", "fg": "#cfe8d6", "muted": "#86a892", "accent": "#4ccf7a", "accent-hi": "#6fdd95",
               "on-accent": "#06110a", "sel": "#11301d", "link": "#6fdd95", "code": "#16211a",
               "bg-in": "#131c15", "halo": "rgba(2,6,3,.85)", "c-name": "#c5e3cd", "c-dim": "#7a9b85",
               "c-subnet": "#a3c4ad", "c-ring": "#4f6e58", "c-bright": "#ffffff", "c-glint": "#e6f7ea",
               "tl-other": "#2f4436", "tl-guide": "#1f2e23", "tl-band": "#2a3d30", "tl-tick": "#2f4436"},
    # Light: vulnScope's Light, with its deeper flagged colours (palette B) so they hold up on white.
    "light": {"t0": "#b98500", "l1": "#d9620f", "l2": "#da3737", "l3": "#bc1e70", "sweep": "#8e9094", "recon": "#1f8a7d",
              "answered": "#3d6fb8", "tried": "#a6a8ab", "bad": "#b3261e", "ok": "#1d7a45",
              "tl-shadow": "0 0 3px #fff,0 0 3px #fff", "shadow": "rgba(0,0,0,.12)", "scheme": "light", "r": "4px",
              "bg": "#f7f7f5", "bar": "#ffffff", "panel": "#ffffff", "head": "#f0f0ed", "ctl": "#ffffff",
              "ctl-line": "#c9c9c4", "ctl-line-hi": "#a3a39e", "hover": "#ecece8", "seg": "#e6e6e2",
              "line": "#e2e2de", "fg": "#1b1c1e", "muted": "#5c5e62", "accent": "#0f6f80", "accent-hi": "#0b5a68",
              "on-accent": "#ffffff", "sel": "#e3f1f3", "link": "#1558b0", "code": "#f0f0ed",
              "bg-in": "#ffffff", "halo": "rgba(255,255,255,.9)", "c-name": "#1b1c1e", "c-dim": "#5c5e62",
              "c-subnet": "#3a3c40", "c-ring": "#8e9094", "c-bright": "#000000", "c-glint": "#ffffff",
              "tl-other": "#c4c6c9", "tl-guide": "#d9dadc", "tl-band": "#cfd1d4", "tl-tick": "#c4c6c9"},
}
assert set(PALETTES) == set(NAMES) and all(set(p) == set(PALETTES[DEFAULT]) for p in PALETTES.values())

MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"


def css() -> str:
    """Every theme's colours as custom properties; the default's also on :root (no theme set)."""
    out = []
    for name in NAMES:
        p = PALETTES[name]
        props = ";".join(f"--{k}:{v}" for k, v in p.items() if k != "scheme")
        sel = f':root,[data-theme="{name}"]' if name == DEFAULT else f'[data-theme="{name}"]'
        out.append(f"{sel}{{{props};--mono:{MONO};color-scheme:{p['scheme']}}}")
    # Matrix is monospaced throughout, as in vulnScope.
    out.append(f'[data-theme="matrix"] body,[data-theme="matrix"] button,[data-theme="matrix"] input,'
               f'[data-theme="matrix"] select,[data-theme="matrix"] textarea{{font-family:{MONO}!important}}')
    out.append(".theme-pick{display:flex;align-items:center;gap:6px;font-size:12.5px;color:var(--muted)}"
               ".theme-pick select{font:inherit;color:var(--fg);background:var(--ctl);border:1px solid var(--ctl-line);"
               "border-radius:var(--r);padding:3px 6px;cursor:pointer}"
               ".theme-pick select:hover{border-color:var(--ctl-line-hi)}"
               ".theme-pick select:focus-visible{outline:2px solid var(--accent);outline-offset:1px}")
    return "\n".join(out)


# Runs in the page's head, before anything is drawn. The same text on every page, so its hash in the
# page's policy is the same too.
INIT_JS = """(function () {
  var NAMES = __NAMES__, DEF = __DEFAULT__, KEY = 'spotter-theme';
  var ok = function (v) { return NAMES.indexOf(v) >= 0 ? v : null; };
  var m = /[?&]theme=([a-z-]+)/.exec(location.search), stored = null;
  try { stored = ok(localStorage.getItem(KEY)); } catch (e) { /* a sandboxed page has no memory */ }
  var cur = ok(m && m[1]) || stored || DEF, root = document.documentElement;
  root.setAttribute('data-theme', cur);
  // the links between a run's pages (report.html, explorer.html...) carry the theme along
  function carry() {
    var links = document.querySelectorAll('a[href]');
    for (var i = 0; i < links.length; i++) {
      var a = links[i], href = a.getAttribute('href');
      if (/^([a-z][a-z0-9+.-]*:|\\/|#)/i.test(href)) continue;
      var hash = href.indexOf('#') >= 0 ? href.slice(href.indexOf('#')) : '';
      var path = href.slice(0, href.length - hash.length), q = '';
      if (path.indexOf('?') >= 0) { q = path.slice(path.indexOf('?') + 1).replace(/(^|&)theme=[^&]*/g, '').replace(/^&/, ''); path = path.slice(0, path.indexOf('?')); }
      if (cur !== DEF) q = (q ? q + '&' : '') + 'theme=' + cur;
      a.setAttribute('href', path + (q ? '?' + q : '') + hash);
    }
  }
  window.spotterTheme = {
    get: function () { return cur; },
    set: function (name) {
      if (!ok(name)) return;
      cur = name; root.setAttribute('data-theme', cur);
      try { localStorage.setItem(KEY, cur); } catch (e) { /* remembered for this page only */ }
      carry();
      document.dispatchEvent(new CustomEvent('spotter-theme', {detail: cur}));
    },
    carry: carry
  };
  document.addEventListener('DOMContentLoaded', function () {
    var pick = document.getElementById('theme-choice');
    if (pick) { pick.value = cur; pick.addEventListener('change', function () { window.spotterTheme.set(pick.value); }); }
    carry();
  });
})();""".replace("__NAMES__", json.dumps(list(NAMES))).replace("__DEFAULT__", json.dumps(DEFAULT))


def picker() -> str:
    """The Theme drop-down (the head script wires it up)."""
    options = "".join(f'<option value="{name}">{label}</option>' for name, label in THEMES)
    return (f'<label class="theme-pick">Theme <select id="theme-choice" aria-label="Theme">{options}</select></label>')


def html_open() -> str:
    """The start of every page: in the default theme until the head script says otherwise."""
    return f'<!doctype html>\n<html lang="en" data-theme="{DEFAULT}">'
