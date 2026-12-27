"""Thème Prisme partagé par la navigation, les graphiques et les formulaires."""
from __future__ import annotations

from base64 import b64encode
from functools import lru_cache
from pathlib import Path

from .artwork import LOGO, CRYSTAL, svg_url
from .components import ICONS

CSS = r"""
:root {
  color-scheme: dark;
  --bg: #050A0C;
  --orange: #FF5A1F;
  --gold: #fcd473;
  --canvas: #101113;
  --panel: #181a1d;
  --raised: #202226;
  --line: #303237;
  --ink: #f7f7f8;
  --body: #d3d5db;
  --muted: #a5a8b2;
  --mint: #70dfbb;
  --violet: #b3b4fd;
  --peach: #ff9877;
  --sky: #8eb7ff;
  --ui: "Instrument Sans", "Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
  --mono: "Cascadia Mono", Consolas, monospace;
}
.stApp, [data-testid="stAppViewContainer"] { background:var(--canvas); color:var(--ink); }
.stApp, .stApp p, .stApp button, .stApp input, .stApp label, .stApp [data-testid="stHtml"],
.stApp h1,.stApp h2,.stApp h3,.stApp h4 { font-family:var(--ui); }
.stApp [data-testid="stHtml"] { color:var(--body); line-height:1.5; font-size:15px; }
.stApp [data-testid="stHtml"] :is(h1,h2,h3,p,dl,dd) { padding:0; margin:0; }
.stApp [data-testid="stHtml"] :is(h1,h2,h3,strong) { color:var(--ink); }
.stApp [data-testid="stHtml"] h2 { font-size:19px; font-weight:575; line-height:1.3; letter-spacing:-.022em; }
.stApp [data-testid="stHtml"] p { color:var(--muted); font-size:14px; line-height:1.58; }
.stApp [data-testid="stHtml"] svg { flex-shrink:0; vertical-align:middle; }
.stApp [data-testid="stHtml"] small { display:block; color:var(--muted); margin-top:4px; font-size:13px; line-height:1.5; }
.stApp [data-testid="stHtml"] strong { font-weight:620; }
.stApp [data-testid="stCaptionContainer"] p,.stApp [data-testid="stCaptionContainer"] {
 color:var(--muted)!important;font-size:14px;opacity:1;
}
[data-testid="stHeader"] { background:transparent!important; height:0!important; pointer-events:none; }
[data-testid="stHeader"] button, [data-testid="stSidebarCollapsedControl"] { pointer-events:auto; }
[data-testid="stDecoration"],[data-testid="stToolbarActions"],.stDeployButton,#MainMenu {display:none!important}
[data-testid="stSidebarCollapsedControl"] { top:12px!important; background:var(--panel); border-radius:8px; }
[data-testid="stMainBlockContainer"] { max-width:1510px; padding:0 clamp(26px,4vw,68px) 60px; }
[data-testid="stElementContainer"] {min-width:0}
[data-testid="stMainBlockContainer"] {container: workspace / inline-size;}
[data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] {gap:20px;}
.stApp [data-testid="stHtml"] .section p {margin-top:4px}
.stApp [data-testid="stHtml"] .section h2 {font-size:22px;}
.glyph {background:currentColor;display:inline-block;flex-shrink:0;vertical-align:middle;mask-position:center;mask-size:contain;mask-repeat:no-repeat;}
/* Navigation */
[data-testid="stSidebar"] { background:#151619; border-right:1px solid #2c2e32;}
@media (min-width: 990px) {
  [data-testid="stSidebar"][aria-expanded="true"] { min-width:232px!important; width:clamp(232px,18vw,268px)!important; max-width:268px!important; }
}
[data-testid="stSidebarHeader"] { height:0!important; padding:0!important; min-height:0!important; }
[data-testid="stSidebarCollapseButton"] { position:absolute;top:17px;right:5px;z-index:5; }
[data-testid="stSidebarUserContent"] { padding:0 6px 10px!important; }
[data-testid="stSidebarUserContent"] > div > [data-testid="stVerticalBlock"],
[data-testid="stSidebarUserContent"] > [data-testid="stVerticalBlock"] { gap:5px; }
.wordmark {display:flex;align-items:center;gap:10px;font-weight:690;font-size:26px;letter-spacing:-1.05px;color:var(--ink);height:78px;padding:0 10px;}
.wordmark i {width:33px;height:37px;background:var(--logo) center/contain no-repeat;}
.wordmark span {font:600 10px var(--mono);letter-spacing:.09em; border:1px solid #42434a; color:#babcc4; border-radius:5px; padding:3px 5px; }
.nav-section { font-size:13px; font-weight:520; color:#9396a0; padding:24px 13px 9px; }
[data-testid="stSidebar"] [data-testid="stPageLink"] a { min-height:44px; border-radius:10px; padding:10px 13px; color:#bdc0c8; background:transparent; display:flex; align-items:center; gap:12px; }
[data-testid="stSidebar"] [data-testid="stPageLink"] a:hover { background:#242529; color:white; }
[data-testid="stSidebar"] [data-testid="stPageLink"] a p {font-size:15px;font-weight:470; color:inherit;line-height:1.5;}
[data-testid="stSidebar"] [data-testid="stPageLink"] [data-testid="stIconMaterial"] {color:inherit; font-size:21px;}
[data-testid="stSidebar"] .st-key-nav-active [data-testid="stPageLink"] a {color:var(--gold);background:#332e21;box-shadow:inset 0 0 0 1px #443b25;}
[data-testid="stSidebar"] .st-key-nav-active a p {font-weight:610;}
[data-testid="stSidebar"] [data-testid="stVerticalBlock"]:has(> .st-key-nav-foot) {gap:6px;}
.st-key-nav-foot {margin-top:max(18px,calc(100dvh - 703px)); padding-top:18px;}
.st-key-nav-foot [data-testid="stPopover"] button { justify-content:flex-start; background:#1d1f23; border-color:#3e4045; }
.local {display:flex; align-items:center; gap:12px; margin-top:11px; padding:20px 12px 7px; border-top:1px solid var(--line); font-size:14px; font-weight:580;color:#e2e3e6;}
.local i,.status i,.severity i {border-radius:50%;display:inline-block;width:7px;height:7px;background:currentColor;}
.local i { color:var(--mint); box-shadow:0 0 0 5px #163332; }
.local small {font-weight:400; font-size:12px!important; margin-top:2px!important;}
.topline,.topline>div,.crumb,.status,.severity,.route,.stat,.finding-summary,.scanner { display:flex;align-items:center; }
.topline {justify-content:space-between;gap:12px;min-height:65px;border-bottom:1px solid #2d2e31; margin-bottom:7px; font-size:14px;}
.topline>div,.crumb { gap:11px; color:var(--muted);}
.topline strong {font-weight:550!important;}
.status,.severity { font-size:12px;font-weight:580;gap:7px;border-radius:30px;white-space:nowrap;width:fit-content;line-height:1.55;padding:4px 11px; }
.status.demo { color:#ecd79f;background:#29251e;border:1px solid #463c29; }
.status.valid {color:var(--mint);background:#112d2a;border:1px solid #284540;}
.status.issue {color:#ffc6b0;background:#331f1d;border:1px solid color-mix(in srgb,var(--orange) 30%,transparent);}
.severity {color:var(--tint);background:color-mix(in srgb,var(--tint) 11%,transparent); padding:4px 10px;}
.severity i,.status i {width:6px;height:6px;}
@media(min-width:801px){.stApp:has([data-testid="stSidebarCollapsedControl"]) .topline {padding-left:36px;}}
/* Titres et commandes */
.overline {color:var(--gold);font-weight:520;font-size:14px;margin-bottom:7px;}
.stApp [data-testid="stHtml"] .page-heading h1 {font-size:clamp(30px,2.65vw,40px); font-weight:565; letter-spacing:-.031em; margin:0 0 5px; line-height:1.12;}
.stApp [data-testid="stHtml"] .page-heading p {font-size:15px;max-width:780px;color:var(--muted);}
.page-heading {padding:4px 0 11px;}
.stApp :is(.stButton, .stFormSubmitButton, .stDownloadButton, .stLinkButton, .stPopover) :is(button,a) {
  min-height:44px; border-radius:10px; padding:8px 16px; transition:background .18s ease,border-color .18s ease,box-shadow .18s ease;
}
.stApp :is(.stButton,.stFormSubmitButton,.stDownloadButton,.stPopover,.stLinkButton) :is(button,a) p {font-size:14px;font-weight:590;letter-spacing:-.012em;}
.stApp :is(button,a)[kind="secondary"],.stApp .stDownloadButton button {background:#1c1e22; color:#f7f7f8; border:1px solid #383b43;}
.stApp :is(button,a)[kind="secondary"]:hover,.stApp .stDownloadButton button:hover {background:#282a2f;border-color:#676976;}
.stApp :is(button,a)[kind="primary"],.stApp .stFormSubmitButton button[kind*="primary"] {background:var(--gold);color:#201b11;border:1px solid #f8d480;box-shadow:inset 0 1px #ffe89d;}
.stApp :is(button,a)[kind="primary"]:hover {background:#ffe59f;color:var(--bg);}
.stApp button[kind="tertiary"] {color:var(--gold);padding:4px 3px; min-height:40px; white-space:nowrap;}
.stApp button[kind="tertiary"] p {font-weight:570;font-size:13.5px;}
.stApp :is(button,a):focus-visible {outline:2px solid var(--gold);outline-offset:3px;}
.stApp button:disabled {opacity:.5;cursor:not-allowed;}
.stApp [data-testid="stWidgetLabel"] p {font-size:14px;font-weight:550;color:#d9dbe0;}
.stApp [data-baseweb="select"]>div,.stApp [data-baseweb="input"] {min-height:43px; border-radius:9px; background:#151619; border-color:#404248;}
.stApp [data-testid="stExpander"] details {border-radius:13px;background:#17181b;border-color:var(--line);}
.stApp [data-testid="stExpander"] summary {padding:14px 17px;}
.stApp [data-testid="stExpander"] summary p {font-weight:550;color:#e5e5e8;font-size:15px;}
.stApp [data-testid="stAlertContainer"] {border-radius:12px;}
.stApp [data-testid="stForm"],.stApp [data-testid="stFileUploaderDropzone"] {border:1px solid var(--line);border-radius:16px;background:var(--panel);padding:22px;}
.stApp [data-testid="stFileUploaderDropzone"] {border-style:dashed;border-color:#535963;}
.stApp [data-baseweb="tab-list"] {gap:26px;}
.stApp [data-baseweb="tab"] p {font-size:15px;font-weight:550;}
.stApp [data-baseweb="tab-panel"] {padding-top:20px;}
.stApp [data-testid="stDataFrame"] {border-radius:12px;overflow:hidden;}
/* Comparaison, preuves et parcours des agents */
.facts {display:grid;grid-template-columns:minmax(135px,22%) 1fr;overflow:hidden;padding:3px 22px!important;}
.facts dt,.facts dd {padding:15px 0!important;overflow-wrap:anywhere;line-height:1.6;font-size:14.5px;}
.facts dt {font-weight:600;color:#f0f0f2;padding-right:15px!important;}
.facts dd {color:#c5c8d0;}
.facts :nth-child(n+3) {border-top:1px solid var(--line);}
.scanner,.notice {display:flex;align-items:center;gap:13px;border-radius:13px;padding:17px 20px;border:1px solid var(--line);background:var(--panel);overflow-wrap:anywhere;}
.scanner span {font-size:14px;color:var(--muted);}
.scanner b {margin-left:auto;color:var(--mint);}
.scanner b.warn {color:var(--peach);}
.notice {color:#efc66a;border-color:#584829;background:#231e17;}
.notice small {color:#dfcba9!important;font-size:14px!important;}
.st-key-form-import,.st-key-form-demo,.st-key-export-md,.st-key-export-json {padding:24px;}
.st-key-export-json .route .square {--tone:var(--mint);}
.st-key-export-md .square,.st-key-export-json .square {width:46px;height:46px;}
.st-key-export-md .route strong,.st-key-export-json .route strong {font-size:19px;display:block;letter-spacing:-.03em;}
.st-key-export-md .route strong:first-letter,.st-key-export-json .route strong:first-letter{text-transform:uppercase;}
.local-tools {display:flex;flex-wrap:wrap;gap:16px 46px;}
.tool {display:flex;align-items:center;gap:12px;--tool-color:var(--mint);}
.tool:nth-child(2) {--tool-color:var(--sky);}
.tool>span {display:grid;place-items:center;width:42px;height:42px;border-radius:12px;color:var(--tool-color);background:color-mix(in srgb,currentColor 10%,transparent);}
.tool small {display:flex!important;gap:5px;align-items:center;margin-top:0!important;}
.tool.found small i {color:var(--mint);}
.tool.missing small,.tool.missing small i {color:var(--peach)!important;}
.private-scan {display:flex;align-items:center;gap:8px;color:var(--muted);font-size:14px;}
.private-scan i {color:var(--mint);}
.st-key-start-scan {margin-top:6px;}
.st-key-start-scan > [data-testid="stElementContainer"]:has([data-testid="stHtml"]) {flex:1 1 250px!important;width:auto!important;}
.step-list {padding:2px 26px;}
.review-log {list-style:none; margin:0; padding:4px 20px; background:var(--panel); border-radius:16px; border:1px solid var(--line);}
.review-log .turn {display:grid; grid-template-columns:30px minmax(165px,23%) 1fr; gap:12px; padding:16px 0; align-items:baseline; --ink:var(--sky);}
.review-log .turn + .turn {border-top:1px solid var(--line);}
.review-log .role-1 {--ink:var(--gold);}
.review-log .role-2 {--ink:var(--peach);}
.review-log .role-3 {--ink:var(--mint);}
.turn > span {font-size:13px; font-variant-numeric:tabular-nums; color:var(--muted);}
.turn .actor {font-size:14px;color:var(--ink);font-weight:580;}
.turn .actor small {font-weight:450;}
.turn strong {font-size:15px;}
.turn.challenge strong {color:var(--peach);}
.turn p {margin-top:3px!important;}
.work-order {padding:22px 24px;border:1px solid #334a41;background:linear-gradient(115deg,#182822,var(--panel));border-radius:16px;}
.work-order span {color:var(--mint);font-size:14px;}
.work-order ol {padding-left:20px;margin:10px 0 0;}
.work-order li {font-size:15px;line-height:1.65;}
@media(max-width:760px){
 .review-log {padding:0 14px;}
 .review-log .turn {grid-template-columns:23px minmax(0,1fr);gap:6px;}
 .turn .actor+div {grid-column:2;}
 .turn .actor {display:flex;flex-wrap:wrap;gap:0 12px;align-items:baseline;}
 .work-order {padding:16px;}
}
.step {position:relative;display:grid; grid-template-columns:auto 1fr minmax(135px,18%);align-items:center;gap:24px;padding:25px 0;}
.step+.step {border-top:1px solid var(--line);}
.step .square {--tone:var(--sky);width:48px;height:48px;border-radius:15px;}
.step:nth-child(2) .square {--tone:var(--gold);}
.step:nth-child(3) .square {--tone:var(--peach);}
.step:nth-child(4) .square {--tone:var(--mint);}
.step-id {font-size:14px;color:var(--muted);}
.step h2 {margin:6px 0!important;}
.step p {max-width:760px; color:#c4c6ce!important;}
.step-output {border-left:1px solid #35363c;text-align:center;padding-left:14px;font-size:13px;color:var(--muted);}
.step-output strong {display:block;font-size:29px;line-height:1.28;font-variant-numeric:tabular-nums;}
.st-key-finding-list {border:1px solid var(--line);background:var(--panel);border-radius:16px;overflow:hidden;}
.st-key-finding-list [class*="st-key-priority-"] {padding:17px 22px;align-items:center;flex-wrap:nowrap!important;}
.st-key-finding-list [class*="st-key-priority-"]+.stVerticalBlock {border-top:1px solid var(--line);}
.st-key-finding-list [class*="st-key-priority-"]:hover {background:var(--raised);}
.full .origin {font-size:14px;flex:.48;}
.full strong {font-size:16px;}
.full small,.location,.detail-rule,.detail-location {font:13px/1.6 var(--mono);overflow-wrap:anywhere;}
.location {color:var(--gold);margin-top:13px;}
.location i {margin-right:5px;}
.inspect h1 {overflow-wrap:anywhere; font-size:clamp(26px,3.1vw,42px)!important;}
.inspect p {overflow-wrap:anywhere;}
.verdict-flow {display:flex;align-items:center;flex-wrap:wrap;gap:18px;padding:24px 28px;background:linear-gradient(109deg,#1d1e20,#22211e);border-radius:17px;border:1px solid var(--line);}
.vote {flex:1;min-width:115px;overflow-wrap:anywhere;}
.vote>span {display:block;font-size:14px;color:#c2c6cc;margin-bottom:10px;font-weight:560;}
.vote>div {display:flex;gap:5px;flex-wrap:wrap;}
.vote .severity {padding:4px 12px;font-size:14px;}
.vote.winner {border-left:1px solid #46423c;padding-left:28px;}
.merge-arrow {color:var(--gold);}
.surface-card {padding:16px 0;overflow-wrap:anywhere;}
.surface-card h4 {font-size:17px;margin:8px 0;color:var(--ink);}
.detail-rule,.detail-location {color:var(--mint);}
.detail-value {margin:8px 0;color:var(--muted);}
.eyebrow {font-size:13px;color:var(--violet);}
.stApp [data-testid="stRadio"] [role="radiogroup"] {gap:6px;background:#17181b;border:1px solid var(--line);padding:5px;border-radius:13px; width:fit-content;}
.stApp [data-testid="stRadio"] [role="radiogroup"] label {margin:0!important;align-items:center;padding:8px 14px!important;min-height:44px;border-radius:8px;cursor:pointer;}
.stApp [data-testid="stRadio"] [role="radiogroup"] label > div:first-child:has(~ div) {position:absolute;opacity:0;pointer-events:none;}
.stApp [data-testid="stRadio"] [role="radiogroup"] label p {font-size:14px; font-weight:580; color:var(--muted);}
.stApp [data-testid="stRadio"] [role="radiogroup"] label > div:last-child {padding:0;}
.stApp [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {background:#383225;}
.stApp [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) p {color:var(--gold);}
.stApp [data-testid="stRadio"] [role="radiogroup"] label:has(input:focus-visible) {outline:2px solid var(--gold);}
.stApp [data-testid="stRadio"] [role="radiogroup"] label:hover p {color:var(--ink);}
@media (max-width: 800px) {
 .facts {grid-template-columns:1fr;padding:12px 16px!important;}
 .facts dt,.facts dd {font-size:14px;padding:6px 0!important;}
 .facts dd {padding-bottom:13px!important;border:0!important;}
 .facts dt {padding-top:10px!important;}
 .step-list {padding:0 19px;}
 .step {grid-template-columns:auto 1fr;gap:15px;padding:20px 0;}
 .step>div:nth-child(2) {grid-column:1/-1;grid-row:2;}
 .step-output {text-align:right;border:0;}
 .step-output strong {display:inline;margin-right:7px;font-size:20px;}
 .merge-arrow,.full .origin {display:none;}
 .vote.winner {border:0;padding:0;}
 .st-key-finding-list [class*="st-key-priority-"] {padding:16px;flex-wrap:wrap!important;}
 .scanner {flex-wrap:wrap;}
 .stApp [data-testid="stRadio"] [role="radiogroup"] {width:100%;}
 .stApp [data-testid="stRadio"] [role="radiogroup"] label {padding:8px!important;}
 .st-key-form-import,.st-key-form-demo,.st-key-export-md,.st-key-export-json {padding:16px;}
}
@media(max-width:550px) {
 .finding-summary.full {flex-direction:column;align-items:flex-start;gap:8px;}
 .st-key-finding-list [class*="st-key-priority-"] {align-items:flex-end!important;}
 .st-key-finding-list .full .square {display:none;}
 .vote {min-width:95px;}
}
/* Comparaisons sur corpus étiquetés */
.score-box {overflow-x:auto; border:1px solid var(--line);border-radius:16px; background:var(--panel);}
.score-box table {border-collapse:collapse;width:100%;font-size:15px;font-variant-numeric:tabular-nums;min-width:530px;}
.score-box :is(th,td) {padding:16px 23px;text-align:left;font-weight:500;vertical-align:middle;border:0;}
.score-box th {font-weight:620;}
.score-box tbody tr {border-top:1px solid var(--line);}
.score-box thead th {color:#c6c8cf;font-size:13px;font-weight:550;background:#202226;}
.score-box tr.merged {--tone:var(--gold);background:#26241e;}
.score-box tr.semgrep {--tone:var(--mint);}
.score-box tr.codeql {--tone:var(--sky);}
.score-box:not(.counts) tbody th {color:var(--tone);}
.score-box:not(.counts) td {width:24%;}
.score-box.counts table {min-width:730px;}
.score-box.counts td,.score-box.counts th:not(:first-child){text-align:right;}
.score-box b {font-weight:600;color:var(--ink);}
.score-line {margin-top:8px;height:6px;background:#34383e;border-radius:4px;overflow:hidden;}
.score-line i {height:100%;background:var(--tone);display:block;border-radius:4px;}
.absent {color:var(--muted);}
.deltas {background:linear-gradient(95deg,#172722,#212223);border:1px solid #2e4036;border-radius:15px;padding:3px 22px;}
.deltas>div {display:grid;grid-template-columns:1.12fr 1fr 1fr 1fr;gap:14px;padding:16px 0;align-items:center;font-size:14px;}
.deltas>div+div {border-top:1px solid #353839;}
.deltas strong {font-size:19px;font-weight:620;letter-spacing:-.025em;color:var(--mint)!important;margin-right:5px;}
.deltas span:nth-child(3) strong {color:var(--peach)!important;}
.deltas span:first-child {font-weight:620;color:var(--ink);}
@media(max-width:1050px){.deltas>div {grid-template-columns:1fr 1fr;}}
@media(max-width:540px){.deltas>div {grid-template-columns:1fr;gap:5px;}.deltas>div span:first-child {margin-bottom:7px;}}
/* Le schéma conserve les valeurs sous forme de texte, avec un verre central indépendant de la largeur. */
.st-key-overview-head, .st-key-summary-footer, .st-key-flow-footer, .st-key-priorities-title, .st-key-filter-line {
  gap:12px!important; justify-content:space-between!important;
}
:is(.st-key-overview-head,.st-key-priorities-title,.st-key-filter-line,.st-key-summary-footer,.st-key-flow-footer,[class*="st-key-priority-"]) > [data-testid="stElementContainer"]:has([data-testid="stHtml"]) {
  flex:1 1 0!important;width:auto!important;min-width:0;
}
.st-key-overview-head .page-heading {padding:0;}
.st-key-overview-head {margin-bottom:6px;}
.st-key-fusion {border:1px solid #393a3d; border-radius:19px;overflow:hidden;background:#181a1d;}
.optics {
  display:grid;grid-template-columns:minmax(145px,18%) minmax(0,1fr) minmax(145px,18%);
  min-height:clamp(232px,19vw,296px);position:relative;isolation:isolate;align-items:center;
  padding:0 clamp(20px,3.4vw,59px);
  background:radial-gradient(ellipse 34% 74% at 35% 33%,#12423b5e,transparent 80%),
    radial-gradient(ellipse 35% 71% at 36% 75%,#16356568,transparent 84%),
    radial-gradient(ellipse 45% 88% at 66% 56%,#7545004f,transparent 76%),
    linear-gradient(115deg,#181b1e,#101418 40%,#171619 84%,#1d1c1b);
}
.optics:before {content:"";position:absolute;inset:0;z-index:-1;background-image:radial-gradient(#a7b3b839 .82px,transparent .92px);background-size:16px 16px;mask-image:linear-gradient(90deg,transparent 4%,#000 32%,#000 68%,transparent 96%);}
.beams {position:relative;align-self:stretch;display:grid;place-items:center;}
.filaments {position:absolute;inset:0;background-size:100% 100%;background-repeat:no-repeat;}
.crystal {position:absolute;width:clamp(167px,17vw,250px);height:100%;background:var(--crystal) center/contain no-repeat;}
.sources {display:grid;grid-template-rows:1fr 1fr;height:83.6%;}
.source {display:flex;align-items:center;gap:13px;position:relative;--tone:#6ce0c0;}
.source:nth-child(2) {--tone:#8daffd;}
.source.muted {--tone:#9ba3af;}
.source:not(.muted):after {content:"";position:absolute;top:50%;right:0;transform:translate(50%,-50%);width:7px;height:7px;border:2px solid color-mix(in srgb,var(--tone),white 50%);background:var(--tone);border-radius:100%;box-shadow:0 0 0 5px color-mix(in srgb,var(--tone) 12%,transparent);}
.source>span,.stat-icon,.square {background:color-mix(in srgb,var(--tone) 10%,transparent);color:var(--tone);display:grid;place-items:center;flex-shrink:0;}
.source>span {width:43px;height:43px;border-radius:13px; box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--tone) 20%,transparent);}
.source strong {font-size:clamp(16px,1.3vw,21px);font-weight:590!important;line-height:1.25;}
.stApp [data-testid="stHtml"] .source small {margin-top:1px;color:#b9c2cc;font-size:14px;}
.outcome {display:flex;position:relative;flex-direction:column;align-items:center;gap:5px;padding-left:14px;text-align:center;}
.outcome strong {font-size:clamp(54px,5vw,72px);line-height:1;color:var(--gold)!important;letter-spacing:-.045em;font-weight:555!important;}
.outcome span {font-size:clamp(16px,1.18vw,21px); font-weight:550;color:#fff3d8;}
.outcome:before {content:"";position:absolute;left:0;top:50%;transform:translate(-50%,-50%);height:9px;width:9px;background:var(--gold);border:2px solid #fff1b2;box-shadow:0 0 0 6px #fec8471c;border-radius:50%;}
.st-key-flow-footer {padding:10px clamp(18px,2.1vw,35px);border-top:1px solid var(--line);}
.flow-facts, .flow-facts span, .distribution, .distribution span {display:flex;align-items:center;}
.flow-facts,.distribution {gap:clamp(14px,2.2vw,36px);flex-wrap:wrap;line-height:1.5;}
.flow-facts span {gap:9px;font-size:14px;font-weight:480;}
.flow-facts span i {color:var(--muted);}
.st-key-priorities,.panel,.facts,.step-list,.st-key-form-import,.st-key-form-demo,.st-key-export-md,.st-key-export-json {background:var(--panel);border:1px solid var(--line);border-radius:16px;}
.st-key-priorities {overflow:hidden;--pad:clamp(18px,2vw,32px);--end:44px;}
.st-key-priorities-title {padding:11px var(--pad);align-items:center;}
.compare {display:grid;grid-template-columns:minmax(0,2.4fr) repeat(2,minmax(0,.82fr)) minmax(0,1fr);align-items:center;gap:10px;}
.compare.legend {padding:11px calc(var(--pad) + var(--end)) 11px var(--pad);color:var(--muted);font-weight:510;font-size:13px;border-top:1px solid var(--line);background:#1d1f23;}
.compare.entry {font-size:15px;font-variant-numeric:tabular-nums;}
.issue {display:flex;gap:14px;align-items:center;min-width:0;overflow-wrap:anywhere;}
.issue strong {font-size:16px;}
.stApp [data-testid="stHtml"] .issue small {margin-top:3px;font-size:12.5px;font-family:var(--mono);}
.square {--tone:#b9c3d3;width:39px;height:39px;border-radius:11px;}
.rating small {display:none!important;}
.rating {display:flex;flex-wrap:wrap;gap:5px;font-weight:470;}
.no-vote {color:var(--muted);}
.st-key-priorities [class*="st-key-priority-"] {cursor:pointer;border-top:1px solid var(--line);position:relative;min-height:84px;flex-wrap:nowrap!important;gap:0!important;padding:12px var(--pad);}
.st-key-priorities [class*="st-key-priority-"] :is(.stButton,[data-testid="stElementContainer"]):has(button) {position:static;}
.st-key-priorities [class*="st-key-open-"] button {position:static;width:var(--end);color:var(--muted);min-height:44px;}
.st-key-priorities [class*="st-key-open-"] button:after {content:"";position:absolute;inset:0;}
.st-key-priorities [class*="st-key-open-"] button:focus-visible:after {outline:2px solid var(--gold);outline-offset:-3px;}
[class*="st-key-open-"] button [data-testid="stMarkdownContainer"] {position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);}
.st-key-priorities [class*="st-key-priority-"]:hover {background:var(--raised);}
[class*="st-key-priority-"]:hover .issue strong,[class*="st-key-priority-"]:hover .finding-summary strong {color:var(--gold);}
.distribution {font-size:13.5px;}
.distribution span {gap:8px;color:var(--muted);}
.distribution b {color:var(--ink);font-weight:590;}
.distribution span i {width:8px;height:8px;border-radius:3px;}
.totals {display:grid;grid-template-columns:repeat(4,minmax(0,1fr));padding:21px 0;border:1px solid var(--line);background:var(--panel);border-radius:16px;}
.stat {gap:clamp(10px,1vw,17px);padding:0 clamp(16px,1.8vw,28px);border-left:1px solid var(--line);--tone:var(--sky);}
.stat:first-child {border:0;}
.stat:nth-child(2){--tone:var(--mint);}
.stat:nth-child(3){--tone:var(--gold);}
.stat:nth-child(4){--tone:var(--peach);}
.stat-icon {height:42px;width:42px;border-radius:12px;}
.stat span {color:var(--body);font-size:14px;line-height:1.35;display:block;font-weight:500;}
.stat strong {display:block;font-size:30px;line-height:1.1;letter-spacing:-.04em;margin-top:5px;font-variant-numeric:tabular-nums;}
.finding-summary {gap:14px;font-size:15px;}
.finding-summary>div {flex:1;min-width:0;overflow-wrap:anywhere;}
.route {gap:14px;}
.route .square {--tone:var(--gold);}
@media (max-width: 1180px) {
 .stat {padding:0 16px;}
 .stat-icon {display:none;}
 .flow-facts {gap:14px;}
 .flow-facts span {font-size:13px;gap:5px;}
 .st-key-flow-footer {padding:9px 17px;}
 .st-key-priorities {--pad:18px;}
 .issue .square {display:none;}
 .source {gap:9px;}
 .source>span {width:35px;height:35px;border-radius:10px;}
 .crystal {width:170px;}
 .compare {grid-template-columns:minmax(0,2fr) .83fr .83fr 1.06fr;}
}
@media (max-width: 1040px) {
 .flow-facts span i {display:none;}
 .st-key-overview-head,.st-key-flow-footer,.st-key-summary-footer {flex-wrap:wrap!important;}
 .optics {padding:0 20px;min-height:208px;}
 .optics {grid-template-columns:138px minmax(0,1fr) 122px;}
 .issue small {letter-spacing:-.025em;}
}
@media (max-width: 800px) {
 [data-testid="stMainBlockContainer"] {padding:0 18px 40px;}
 .topline {min-height:62px;font-size:13px;padding-left:36px;}
 .crumb {display:none;}
 .status {font-size:12px;}
 .totals {grid-template-columns:repeat(2,minmax(0,1fr));row-gap:22px;padding:20px 0;}
 .stat:nth-child(3){border:0;}
 .stat strong {font-size:27px;}
 .stApp [data-testid="stHtml"] h2 {font-size:18px;}
 .stApp [data-testid="stHtml"] .section h2 {font-size:19px;}
 .st-key-flow-footer > [data-testid="stElementContainer"]:has([data-testid="stHtml"]) {flex-basis:100%!important;}
 .st-key-flow-footer {gap:0!important;}
 .flow-facts {padding:4px 0;}
 .st-key-overview-head>[data-testid="stElementContainer"]:has([data-testid="stHtml"]) {flex-basis:100%!important;}
 .st-key-overview-head .page-heading {padding:0 0 5px;}
 .st-key-overview-head {justify-content:flex-start!important;margin-bottom:0;}
}
@media (max-width:700px) {
 .compare.legend {display:none;}
 .compare.entry {grid-template-columns:1fr auto;gap:10px;}
 .compare.entry .issue {grid-column:1/-1;}
 .compare.entry .retained {grid-area:2/2/4/3;}
 .compare .rating {font-size:13px;align-items:center;}
 .rating small {display:block!important;margin:0!important;min-width:64px;}
 .st-key-priorities [class*="st-key-priority-"] {padding:16px var(--pad);}
 .st-key-priorities {--end:30px;}
 .st-key-summary-footer > [data-testid="stElementContainer"]:has([data-testid="stHtml"]) {flex-basis:100%!important;}
 .distribution {gap:10px 18px;}
 .optics {grid-template-columns:92px minmax(0,1fr) 98px;padding:0 14px;min-height:185px;}
 .source>span {display:none;}
 .source strong,.outcome span {font-size:14px;}
 .crystal {width:126px;}
 .flow-facts {gap:10px 14px;}
 .st-key-priorities-title {gap:4px!important;}
}
@media (max-width:550px) {
 .optics {display:flex;flex-direction:column;padding:17px 14px;}
 .sources {display:flex;justify-content:space-around;gap:15px;width:100%;height:auto;}
 .source {text-align:center;}
 .source:not(.muted):after,.outcome:before {display:none;}
 .source strong {font-size:16px;}
 .beams {height:174px;width:100%;align-self:center;container-type:inline-size;}
 .filaments {inset:auto;height:119cqw;width:174px;transform:rotate(90deg) scaleY(-1);}
 .source:not(.muted) strong {color:var(--tone)!important;}
 .outcome {flex-direction:row;gap:10px;padding:0;}
 .outcome strong {font-size:28px;}
 .outcome span {font-size:17px;}
 .st-key-flow-footer {padding:10px 16px;}
 .flow-facts {display:grid;gap:5px;}
 .flow-facts span i {display:inline-block;}
 .st-key-overview-head {gap:8px!important;}
 .st-key-overview-head button {padding:8px 12px!important;}
 .st-key-priorities {--pad:14px;}
 .st-key-priorities-title h2 {font-size:16px!important;}
 .finding-summary {font-size:14px;gap:6px;}
 .severity {font-size:12px!important;padding:4px 8px;}
 .stat {padding:0 12px;}
 .stat span {font-size:13px;}
}
/* Les colonnes suivent la place réellement disponible, y compris après redimensionnement du menu. */
.stApp [data-testid="stTextInput"] input {min-height:44px;}
.stApp [data-baseweb="select"]>div {min-height:46px;}
.st-key-finding-list > [data-testid="stLayoutWrapper"] + [data-testid="stLayoutWrapper"] {border-top:1px solid var(--line);}
.st-key-finding-list [class*="st-key-priority-"] {position:relative;}
.st-key-finding-list [class*="st-key-priority-"] :is(.stButton,[data-testid="stElementContainer"]):has(button),
.st-key-finding-list button[kind="tertiary"] {position:static;}
.st-key-finding-list button[kind="tertiary"]:after {content:"";position:absolute;inset:0;}
.st-key-finding-list button[kind="tertiary"]:focus-visible:after {outline:2px solid var(--gold);outline-offset:-3px;}
@container workspace (max-width:810px) {
 .st-key-triage-controls [data-testid="stHorizontalBlock"] {display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px!important;}
 .st-key-triage-controls [data-testid="stColumn"] {width:100%!important;min-width:0!important;}
 .st-key-flow-footer .flow-facts {gap:12px;}
 .st-key-flow-footer .flow-facts i {display:none;}
 .score-box :is(th,td) {padding:14px 11px;}
 .score-box.counts table {min-width:0;}
 .score-box.counts th {overflow-wrap:anywhere;}
}
@container workspace (max-width:660px) {
 [data-testid="stHorizontalBlock"]:has(> [data-testid="stColumn"]) {flex-wrap:wrap!important;}
 [data-testid="stColumn"] {min-width:100%!important;}
 .st-key-overview-head > [data-testid="stElementContainer"]:has([data-testid="stHtml"]) {flex-basis:100%!important;}
 .st-key-overview-head {justify-content:flex-start!important;}
 .st-key-flow-footer > [data-testid="stElementContainer"]:has([data-testid="stHtml"]) {flex-basis:100%!important;}
 .st-key-flow-footer {gap:3px!important;}
 .score-box table,.score-box tbody {min-width:0;display:block;}
 .score-box thead {position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden;}
 .score-box tbody tr {display:grid;gap:12px;grid-template-columns:repeat(3,1fr);padding:16px;}
 .score-box.counts tbody tr {grid-template-columns:1fr 1fr;}
 .score-box tbody tr:first-child {border:0;}
 .score-box th,.score-box td,.score-box:not(.counts) td,.score-box.counts td {display:block;width:auto;min-width:0;padding:0;text-align:left;}
 .score-box tbody th {grid-column:1/-1;}
 .score-box.counts th {grid-column:1;}
 .score-box.counts td:first-of-type {display:flex;align-items:baseline;gap:6px;}
 .score-box td:before {content:attr(data-label);display:block;font-size:13px;color:var(--muted);margin-bottom:4px;}
 .score-box .score-line {margin-top:4px;}
 .st-key-finding-list [class*="st-key-priority-"] {flex-wrap:nowrap!important;padding:13px 16px;}
 .st-key-finding-list .finding-summary {flex-flow:column;align-items:start;gap:8px;}
 .st-key-finding-list .full .origin {display:flex;gap:6px;flex-wrap:wrap;align-items:center;font-size:13px;}
 .st-key-finding-list .full .origin small {margin-top:0;}
 .st-key-finding-list .square {display:none;}
 .st-key-finding-list button p {font-size:13px;}
 .st-key-finding-list .full strong {font-size:15px;}
}
@container workspace (max-width:480px) {
 .st-key-flow-footer .flow-facts {gap:6px;}
 .st-key-flow-footer .flow-facts i {display:inline-block;}
 .st-key-filter-line .section h2 {font-size:16px!important;}
 .st-key-filter-line {gap:5px!important;}
 .st-key-filter-line button p {font-size:13px!important;}
 .st-key-triage-controls [data-testid="stHorizontalBlock"] {gap:10px!important;}
 .st-key-finding-list [class*="st-key-priority-"] {gap:6px!important;}
 .st-key-finding-list button p {position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);}
 .st-key-finding-list button[kind="tertiary"] {width:32px;min-height:44px;}
 .topline {flex-wrap:wrap;gap:4px 8px;padding-block:8px;}
 .status {font-size:11px;white-space:normal;}
 .stApp [data-testid="stRadio"] [role="radiogroup"] {display:grid;grid-template-columns:1fr 1fr;gap:3px;}
 .stApp [data-testid="stRadio"] [role="radiogroup"] label {min-height:44px;}
 .stApp [data-testid="stRadio"] [role="radiogroup"] label p {font-size:13px;}
 .stApp [data-testid="stRadio"] [role="radiogroup"]:has(label:nth-of-type(3):last-of-type) label:first-of-type {grid-column:1/-1;}
 .stApp [data-testid="stRadio"] [role="radiogroup"] {width:100%!important;}
 .local-tools {display:grid;grid-template-columns:1fr 1fr;gap:12px;}
 .tool {align-items:flex-start;gap:6px;}
 .tool>span {width:22px;height:22px;background:transparent;}
 .tool small {font-size:12px!important;}
 .tool small i {display:none;}
 .distribution {display:grid;grid-template-columns:1fr 1fr;}
 .distribution b {margin-left:auto;}
 .st-key-summary-footer {padding:0 4px;}
 .st-key-summary-footer > [data-testid="stElementContainer"]:has(button) {width:100%!important;}
 .st-key-summary-footer button {width:100%;}
 .stApp [data-testid="stForm"] {padding:16px;}
 .stApp [data-testid="stFileUploaderDropzone"] {padding:14px;}
 .step-output {max-width:200px;}
}
@media (prefers-reduced-motion: no-preference) {
 .crystal {animation:arrive .54s ease-out both;}
 @keyframes arrive {from{opacity:.45;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}
 .st-key-priorities [class*="st-key-priority-"], .issue strong {transition:background-color .18s,color .18s;}
 /* Les boutons de ligne sont étendus par :after. Une transformation réduirait
    leur zone cliquable au chevron entre l’appui et le relâchement. */
 .stApp button:is([kind="primary"],[kind="secondary"]):active:not(:disabled) {transform:scale(.986);}
}
@media (prefers-reduced-motion: reduce) {
 *,*::before,*::after {transition-duration:.01ms!important;animation-duration:.01ms!important;scroll-behavior:auto!important;}
}
"""


@lru_cache(maxsize=1)
def _style() -> str:
    folder = Path(__file__).with_name("fonts")
    font = b64encode((folder / "latin.woff2").read_bytes()).decode()
    face = (folder / "font.css").read_text(encoding="utf-8").replace("./latin.woff2", f"data:font/woff2;base64,{font}")
    variables = f":root{{--crystal:{svg_url(CRYSTAL)};--logo:{svg_url(LOGO)};}}"
    masks = []
    for name, path in ICONS.items():
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
               f'stroke="black" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
               f'<path d="{path}"/></svg>')
        masks.append(f".glyph-{name}{{mask-image:{svg_url(svg)}}}")
    return f"<style>{face}{variables}{CSS}{''.join(masks)}</style>"


def apply_theme(st) -> None:
    st.html(_style())
