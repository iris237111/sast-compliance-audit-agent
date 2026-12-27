"""Identité de Prisme et diagramme de fusion. Tous les dessins sont locaux."""
from __future__ import annotations

from base64 import b64encode
from functools import lru_cache
from math import sin, pi


def svg_url(svg: str) -> str:
    return "url(data:image/svg+xml;base64," + b64encode(svg.encode()).decode() + ")"


LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 42 40">
<path d="M1 35 20 2l5 9L11 35Z" fill="#ffda7a"/>
<path d="M22 2h0M26.5 13.5 40 35H29.5L21.6 22Z" fill="#ffe9ac"/>
<path d="M14 35 20.4 24 27 35Z" fill="#e9a344"/>
</svg>"""

# Les courbes montrent un chemin, sans coder de quantité par leur épaisseur.
# Chaque branche est indépendante pour pouvoir désactiver un analyseur absent.
@lru_cache(maxsize=8)
def streams(semgrep: bool, codeql: bool, output: bool) -> str:
    parts = []
    for start, offset, color, tint, active in [
        (0, -46, "#51e4c1", "#b8fff0", semgrep),
        (0, 46, "#799fff", "#cfe2ff", codeql),
        (300, 0, "#ffb73c", "#fff2ad", output),
    ]:
        if not active:
            continue
        paths = []
        # Une nappe de filaments se resserre à l’entrée et à la sortie du verre.
        for n in range(30):
            u = n / 29
            if offset:
                s = 1 if offset > 0 else -1
                y = 110 + offset
                d = (f"M0 {y:.1f} C94 {y + s*(54*u-18):.1f} 131 {110-s*(69*u-24):.1f} "
                     f"212 {110+s*(45*u-28):.1f} S258 {110+s*(u*26-12):.1f} 300 110")
            else:
                d = (f"M300 110 C384 {22+u*145:.1f} 423 {188-u*160:.1f} 501 {117+u*6:.1f}"
                     f" Q542 {134-54*u:.1f} 600 110")
            power = .18 + .65 * sin(pi*u)**3
            paths.append(f'<path d="{d}" stroke-opacity="{power:.2f}" stroke-width=".83"/>')
        y = 110 + offset
        parts.append(f'<g stroke="{color}">{"".join(paths)}</g>')
        main = (f"M0 {y} C112 {y} 141 110 300 110" if offset else
                "M300 110 C402 70 442 136 600 110")
        parts.append(f'<path d="{main}" stroke="{color}" stroke-width="12" opacity=".35" filter="url(#soft)"/>'
                     f'<path d="{main}" stroke="{tint}" stroke-width="1.4" opacity=".93"/>')
        # Reflets fixes, y compris lorsque les animations sont désactivées.
        for n in range(21):
            x = 15 + n * 13.5
            t = x / 300
            cy = 110 + offset*(1-t)**1.45 + sin(2.2*n) * (8 + (n % 5)*8) * sin(t*pi)
            parts.append(f'<circle cx="{start+x:.1f}" cy="{cy:.1f}" r="{.5+(n%4)*.24:.2f}" '
                         f'fill="{tint}" opacity="{.29+(n%3)*.2:.1f}"/>')
    return svg_url('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 220" '
                   'preserveAspectRatio="none" fill="none"><defs><filter id="soft" '
                   'x="-20%" y="-200%" width="140%" height="500%"><feGaussianBlur stdDeviation="8"/>'
                   '</filter></defs>' + ''.join(parts) + '</svg>')


CRYSTAL = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 232 210" fill="none">
<defs>
 <linearGradient id="edge" x2=".92" y2=".32">
  <stop stop-color="#8ebbff"/><stop offset=".25" stop-color="#d0fff8"/>
  <stop offset=".45" stop-color="#fff"/><stop offset=".81" stop-color="#ffc96d"/><stop offset="1" stop-color="#fffbcb"/>
 </linearGradient>
 <linearGradient id="facet" x1=".08" y1=".92" x2=".71" y2=".26">
  <stop stop-color="#7e94eb" stop-opacity=".75"/><stop offset=".08" stop-color="#32405a" stop-opacity=".93"/>
  <stop offset=".3" stop-color="#304052" stop-opacity=".68"/><stop offset=".51" stop-color="#101c25" stop-opacity=".43"/>
  <stop offset=".65" stop-color="#516466" stop-opacity=".8"/><stop offset=".93" stop-color="#bcc4ba" stop-opacity=".3"/>
  <stop offset="1" stop-color="#e5ddab" stop-opacity=".72"/>
 </linearGradient>
 <linearGradient id="cut" x1=".49" y1=".8" x2=".77" y2=".65">
  <stop stop-color="#85501b"/><stop offset=".32" stop-color="#ffd085"/><stop offset=".56" stop-color="#fdedbe"/>
  <stop offset=".76" stop-color="#a77037"/><stop offset="1" stop-color="#493123"/>
 </linearGradient>
 <linearGradient id="floor" y2=".04">
  <stop stop-color="#3c6092"/><stop offset=".17" stop-color="#b5ceff"/><stop offset=".29" stop-color="#4d6081"/>
  <stop offset=".62" stop-color="#bcbab6"/><stop offset=".75" stop-color="#685544"/><stop offset=".96" stop-color="#ffda88"/>
 </linearGradient>
 <radialGradient id="gold"><stop stop-color="#fff"/><stop offset=".13" stop-color="#ffe7a3"/>
  <stop offset=".45" stop-color="#ffac30" stop-opacity=".49"/><stop offset="1" stop-color="#fd9b22" stop-opacity="0"/>
 </radialGradient>
 <radialGradient id="blue"><stop stop-color="#78fbea"/><stop offset=".27" stop-color="#5addff" stop-opacity=".62"/>
  <stop offset="1" stop-color="#5a9bec" stop-opacity="0"/>
 </radialGradient>
 <filter id="blur" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="4"/></filter>
</defs>
<ellipse cx="116" cy="184" rx="100" ry="7" fill="#050608" opacity=".88" filter="url(#blur)"/>
<path d="M17 173 130 143 216 152 184 173Z" fill="url(#floor)" stroke="#d3cecb"/>
<path d="M100 22 133 12 216 152 184 173Z" fill="url(#cut)" stroke="url(#edge)" stroke-width="1.2"/>
<path d="M105 26 131 17 206 150 186 163Z" fill="#2f2e2d" opacity=".6" stroke="#ffe5b2"/>
<path d="M132 13 128 40 214 152Z" fill="#fff6d6" opacity=".28"/>
<path d="M100 22 133 12 51 149 17 173Z" fill="#9beadc" opacity=".25" stroke="#dcfbf9"/>
<path d="M100 22 17 173H184Z" fill="url(#facet)" stroke="url(#edge)" stroke-width="2.4" stroke-linejoin="round"/>
<path d="M17 173 100 22 99 46 39 160Z" fill="url(#edge)" opacity=".36"/>
<path d="M17 173 39 160 164 160 184 173Z" fill="url(#floor)" opacity=".58"/>
<path d="M100 22 99 46 164 160 184 173Z" fill="#fffbed" opacity=".15"/>
<path d="M100 32 26 168H176Z M100 46 39 160H164Z" stroke="url(#edge)" opacity=".69"/>
<path d="M40 159 113 69 130 100 58 159Z" fill="#d6f8ff" opacity=".099"/>
<path d="M51 115 176 99 71 78 149 103 42 138Z" fill="url(#edge)" opacity=".7" filter="url(#blur)"/>
<path d="M65 85 179 103 48 119 136 113 64 88Z" fill="#ffefbe" opacity=".28"/>
<path d="M49 116 179 103 66 84M55 110 161 102M63 94 163 106" stroke="url(#edge)" opacity=".88"/>
<ellipse cx="60" cy="96" rx="45" ry="38" fill="url(#blue)"/>
<ellipse cx="169" cy="104" rx="64" ry="58" fill="url(#gold)"/>
<path d="M130 104H214M164 90 174 119M98 22 134 12M88 45 103 18M19 173H183" stroke="#fff9da" stroke-linecap="round"/>
<path d="M48 120 64 87 51 119 77 111Z" fill="#fff" opacity=".93"/>
<path d="m150 105 16 -3 2 -9 3 9 24 1-23 3-2 8-4-8Z" fill="white"/>
<path d="M24 177H179L207 159 181 181Z" fill="url(#floor)" opacity=".4" filter="url(#blur)"/>
</svg>"""
