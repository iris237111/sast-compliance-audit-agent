"""Système visuel commun : fond existant, surfaces et accents orange affinés."""
from __future__ import annotations


CSS = r"""
:root {
  color-scheme: dark;
  --bg: #050A0C;
  --surface: rgba(13, 19, 21, .86);
  --surface-raised: rgba(18, 26, 28, .92);
  --line: rgba(255, 255, 255, .10);
  --line-strong: rgba(255, 255, 255, .16);
  --text: #F4F1EC;
  --muted: #9AA2A6;
  --orange: #FF5A1F;
  --orange-soft: rgba(255, 90, 31, .12);
  --critical: #FF655D;
  --high: #FF784D;
  --medium: #E7A847;
  --low: #68B994;
  --info: #89949A;
  --unknown: #69747A;
  --mono: "JetBrains Mono", Consolas, monospace;
  --ui: Inter, "Manrope", system-ui, -apple-system, "Segoe UI", sans-serif;
}
html, body, [class*="css"] { font-family: var(--ui); }
body { color: var(--text); }
/* Le fond fourni par le projet est conservé. */
.stApp { color: var(--text); background: radial-gradient(ellipse at 24% -10%,rgba(200,80,30,.35),transparent 34%),radial-gradient(ellipse at 60% 3%,rgba(255,90,31,.17),transparent 36%),#050A0C; }
[data-testid="stAppViewContainer"], [data-testid="stHeader"] { background: transparent; }
[data-testid="stHeader"] { height: 2rem; }
[data-testid="stDecoration"], [data-testid="stStatusWidget"] { display: none; }
[data-testid="stSidebar"] { display: none; }
.block-container { max-width: 1480px; padding: 1.25rem clamp(1rem, 4vw, 3.5rem) 3.5rem; position: relative; }
.block-container:before { content: ""; position: fixed; inset: 8px; border: 1px solid rgba(255,255,255,.1); border-radius: 24px; pointer-events: none; z-index: 0; }
.block-container:after { content: ""; position: fixed; inset: 8px; border-radius: 24px; pointer-events: none; z-index: 0; opacity: .11; background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 180 180' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.84' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='.3'/%3E%3C/svg%3E"); }
[data-testid="stMainBlockContainer"] { background-image: repeating-linear-gradient(90deg,transparent 0,transparent calc(16.66% - .5px),rgba(255,255,255,.035) 16.66%,transparent calc(16.66% + .5px)); background-attachment: fixed; }
[data-testid="stMainBlockContainer"] > * { position: relative; z-index: 1; }

/* Navigation */
[data-testid="stNavigation"] { position: relative; z-index: 20; background: rgba(7,11,13,.98) !important; border: 1px solid var(--line) !important; border-radius: 12px !important; padding: .24rem .38rem !important; backdrop-filter: blur(14px); }
[data-testid="stNavigation"] a { color: #B7B9B8 !important; font-size: .78rem !important; border-radius: 8px !important; padding: .5rem .7rem !important; }
[data-testid="stNavigation"] a[aria-current="page"] { color: white !important; background: var(--orange-soft) !important; }
[data-testid="stNavigation"] a[aria-current="page"]:before { content: ""; display: inline-block; width: 5px; height: 5px; border-radius: 50%; background: var(--orange); margin: 0 .4rem .08rem 0; }

h1, h2, h3, h4, p, li, label, span { font-family: var(--ui); }
h1, h2, h3, h4 { color: var(--text); letter-spacing: -.03em; }
p, li { color: #C2C2BF; line-height: 1.58; }
[data-testid="stCaptionContainer"] { color: var(--muted); }
.masthead { display: flex; align-items: center; gap: 1rem; min-height: 3rem; border-bottom: 1px solid var(--line); margin: 0 0 1.8rem; padding: .2rem .15rem .7rem; }
.brand { font-size: .74rem; font-weight: 820; letter-spacing: .12em; color: var(--text); }
.brand sup { font-size: .48rem; color: var(--orange); margin-left: .1rem; }
.brand-sub { border-left: 1px solid var(--line-strong); padding-left: .85rem; color: var(--muted); font-size: .68rem; }
.mast-right { margin-left: auto; color: #B2B7B8; font-size: .6rem; letter-spacing: .1em; text-transform: uppercase; }
.live-dot { color: var(--low); font-size: .8rem; margin-right: .35rem; }

/* Page hierarchy */
.eyebrow { font-size: .61rem; letter-spacing: .13em; text-transform: uppercase; color: #C4A18D; font-weight: 740; }
.hero-title { font-size: clamp(2.6rem, 5.3vw, 5rem); line-height: .98; letter-spacing: -.06em; font-weight: 770; margin: .65rem 0 .9rem; max-width: 800px; }
.hero-fade { background: linear-gradient(100deg,#F4F1EC 0%,#A9AAA7 75%); background-clip: text; -webkit-background-clip: text; color: transparent; }
.hero-copy { font-size: .88rem; max-width: 42rem; color: #A8ADAA; line-height: 1.62; }
.hero-meta { margin-top: .9rem; color: #9B8980; font-size: .56rem; letter-spacing: .14em; font-weight: 740; }
.hero-meta span { color: var(--orange); padding: 0 .3rem; }
.page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 1rem; margin: 0 0 1rem; }
.page-title { font-size: clamp(1.9rem, 3.7vw, 3rem); line-height: 1.02; letter-spacing: -.05em; margin: .35rem 0; }
.page-desc { font-size: .82rem; color: #A9AEAD; max-width: 54rem; }
.run-tag { border: 1px solid var(--line); border-radius: 8px; padding: .42rem .65rem; color: #C7C8C5; font-size: .56rem; letter-spacing: .08em; white-space: nowrap; background: rgba(11,16,18,.45); }
.section-title { font-size: .98rem; font-weight: 730; letter-spacing: -.02em; margin: 1.8rem 0 .35rem; position: relative; padding-left: .7rem; }
.section-title:before { content: ""; position: absolute; left: 0; top: .15em; bottom: .15em; width: 2px; background: var(--orange); border-radius: 2px; }
.section-copy { color: var(--muted); font-size: .75rem; margin: .15rem 0 .8rem; }

/* Surfaces and data hierarchy */
.surface-card, .detail-panel, .chart-panel, .empty-state, .rationale-card, .review-card { border: 1px solid var(--line); border-radius: 12px; background: var(--surface); padding: 1rem 1.05rem; box-shadow: 0 10px 32px rgba(0,0,0,.10); }
.surface-card { height: 100%; }
.surface-card h3 { font-size: .98rem; margin: .35rem 0 .55rem; }
.surface-card-title { color: #E7E4DE; font-size: .75rem; font-weight: 680; margin-bottom: .55rem; }
.empty-state { text-align: left; border-style: dashed; padding: 1.25rem; }
.empty-state-mark { font-size: 1.15rem; color: var(--orange); margin-bottom: .4rem; }
.empty-state-title { font-weight: 730; color: var(--text); }
.empty-state-copy { max-width: 38rem; color: var(--muted); font-size: .76rem; margin: .4rem 0; }
.detail-panel { border-top: 1px solid rgba(255,90,31,.45); }
.detail-kicker, .detail-field { font-size: .57rem; color: var(--muted); text-transform: uppercase; letter-spacing: .1em; font-weight: 760; }
.detail-severity { display: inline-block; border: 1px solid currentColor; border-radius: 5px; padding: .22rem .42rem; font-size: .59rem; font-weight: 820; letter-spacing: .06em; }
.detail-rule { font-size: .86rem; font-weight: 720; overflow-wrap: anywhere; margin: .55rem 0 .25rem; }
.detail-location, .evidence-code { font: .66rem/1.5 var(--mono); color: #C4C4BE; overflow-wrap: anywhere; }
.detail-message, .detail-value { font-size: .72rem; line-height: 1.5; color: #C7C6C0; margin: .18rem 0 .55rem; }
.detail-divider { border-top: 1px solid var(--line); margin: .65rem 0; }
.rationale-card { padding: .75rem .9rem; margin: .4rem 0; font-size: .72rem; line-height: 1.5; color: #CCC; border-left: 2px solid rgba(255,90,31,.55); }
.detail-section-label { margin: .9rem 0 .25rem; color: #D3D2CE; font-size: .68rem; font-weight: 720; letter-spacing: .04em; }
.review-note { padding: .7rem .85rem; margin: .65rem 0; border: 1px solid rgba(231,168,71,.27); border-radius: 9px; background: rgba(231,168,71,.07); color: #D8D2C3; font-size: .69rem; line-height: 1.5; }
.review-note-title { display: block; margin-bottom: .22rem; color: #E9BC6E; font-size: .61rem; text-transform: uppercase; letter-spacing: .07em; font-weight: 740; }
.review-card { border-color: rgba(255,90,31,.22); }
.review-title { font-weight: 730; font-size: .75rem; color: #FFAD88; }
.review-copy { font-size: .7rem; color: #B7B9B7; margin-top: .35rem; }
.agent-step { min-height: 9rem; border: 1px solid var(--line); border-radius: 12px; padding: .9rem; background: rgba(12,18,20,.78); position: relative; }
.agent-step:before { content: ""; position: absolute; left: 0; top: .9rem; bottom: .9rem; width: 2px; background: rgba(255,90,31,.55); border-radius: 2px; }
.agent-index { color: var(--orange); font: .6rem/1 var(--mono); letter-spacing: .08em; }
.agent-title { margin: .55rem 0 .25rem; color: var(--text); font-size: .8rem; font-weight: 730; }
.agent-role, .agent-detail { font-size: .68rem; color: var(--muted); line-height: 1.45; }
.agent-status { display: inline-block; margin-top: .6rem; border: 1px solid var(--line); border-radius: 6px; padding: .2rem .4rem; font-size: .57rem; color: #D7D3CC; }
.badge-row { display: flex; flex-wrap: wrap; gap: .4rem; margin: .8rem 0; }
.soft-badge { border: 1px solid var(--line); background: rgba(10,15,17,.54); border-radius: 7px; padding: .3rem .5rem; color: #BEC2C1; font-size: .59rem; letter-spacing: .03em; }
.kpi-card { height: 100%; min-height: 6.4rem; border: 1px solid var(--line); border-radius: 12px; padding: .85rem .95rem; background: rgba(10,16,18,.74); }
.kpi-label { color: var(--muted); font-size: .58rem; letter-spacing: .08em; text-transform: uppercase; font-weight: 720; }
.kpi-value { color: var(--text); font-size: 1.65rem; letter-spacing: -.04em; font-weight: 760; margin: .22rem 0; }
.kpi-note { font-size: .64rem; color: #A2A8A8; }
.severity-row { display: grid; grid-template-columns: 6.6rem 1fr 2rem; align-items: center; gap: .7rem; margin: .55rem 0; }
.severity-name, .severity-count { color: #C6C8C5; font-size: .68rem; }
.severity-track { height: .38rem; background: rgba(255,255,255,.08); border-radius: 99px; overflow: hidden; }
.severity-fill { height: 100%; border-radius: inherit; }
.severity-count { text-align: right; font-family: var(--mono); }
.bar-row { display: grid; grid-template-columns: 5.5rem 1fr 1.4rem; align-items: center; gap: .55rem; margin: .48rem 0; }
.bar-label, .bar-value { font-size: .64rem; color: #C6C8C5; }
.bar-track { height: .38rem; background: rgba(255,255,255,.08); border-radius: 99px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: inherit; }
.bar-value { text-align: right; font-family: var(--mono); }

/* Workflow */
.pipeline { display: flex; align-items: center; flex-wrap: wrap; gap: .38rem; padding: .75rem .85rem; border: 1px solid var(--line); border-radius: 10px; background: rgba(13,19,21,.55); margin: .85rem 0 1.35rem; }
.pipeline-label { color: var(--muted); font-size: .55rem; text-transform: uppercase; letter-spacing: .11em; margin-right: .35rem; }
.pipeline-node { display: flex; align-items: center; gap: .38rem; color: #D4D3CE; font-size: .64rem; }
.pipeline-node i { display: grid; place-items: center; width: 1.25rem; height: 1.25rem; border: 1px solid rgba(255,90,31,.42); border-radius: 6px; font-style: normal; font-size: .52rem; color: var(--orange); }
.pipeline-link { height: 1px; width: clamp(8px, 2vw, 28px); background: rgba(255,255,255,.15); }

/* Inputs, buttons, tables and feedback */
[data-testid="stMetric"] { min-height: 5.8rem; padding: .85rem .9rem; border: 1px solid var(--line); border-radius: 12px; background: rgba(10,16,18,.72); }
[data-testid="stMetricLabel"] p { color: var(--muted) !important; font-size: .59rem; text-transform: uppercase; letter-spacing: .08em; font-weight: 720; }
[data-testid="stMetricValue"] { color: var(--text) !important; font-size: 1.5rem; font-weight: 740; }
[data-testid="stButton"] button, [data-testid="stDownloadButton"] button, [data-testid="stLinkButton"] a { min-height: 2.35rem; border: 1px solid var(--line-strong) !important; border-radius: 8px !important; padding: .42rem .82rem; color: var(--text) !important; background: rgba(255,255,255,.025) !important; font-size: .76rem !important; font-weight: 650 !important; transition: background .16s ease, border-color .16s ease, transform .16s ease !important; }
[data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover, [data-testid="stLinkButton"] a:hover { background: rgba(255,90,31,.10) !important; border-color: rgba(255,90,31,.55) !important; color: white !important; transform: translateY(-1px); }
[data-testid="stButton"] button[kind="primary"] { background: var(--orange) !important; border-color: var(--orange) !important; color: #1A0C06 !important; }
[data-testid="stButton"] button[kind="primary"]:hover { background: #FF7445 !important; border-color: #FF7445 !important; }
[data-testid="stTextInput"] input, [data-testid="stSelectbox"] [data-baseweb="select"] > div, [data-testid="stTextArea"] textarea { background: rgba(8,14,16,.82) !important; color: var(--text) !important; border: 1px solid var(--line-strong) !important; border-radius: 8px !important; min-height: 2.45rem; }
[data-testid="stTextInput"] input:focus, [data-testid="stTextArea"] textarea:focus { border-color: rgba(255,90,31,.7) !important; box-shadow: 0 0 0 1px rgba(255,90,31,.15) !important; }
[data-testid="stFileUploader"] section { background: rgba(8,14,16,.62); border: 1px dashed var(--line-strong); border-radius: 10px; }
[data-testid="stDataFrame"] { border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
[data-testid="stDataFrame"] [role="grid"] { font-size: .7rem; }
[data-testid="stExpander"] { border: 1px solid var(--line); border-radius: 9px; background: rgba(13,19,21,.62); }
[data-testid="stExpander"] summary { color: #DDD; font-size: .76rem; }
[data-testid="stAlert"] { border-radius: 9px; background: rgba(13,19,21,.9); }
[data-testid="stAlert"] p { font-size: .75rem; }
[data-baseweb="tab-list"] { gap: .35rem; border-bottom: 1px solid var(--line); }
[data-baseweb="tab"] { border-radius: 6px 6px 0 0; color: #AAA !important; font-size: .75rem; }
[aria-selected="true"][data-baseweb="tab"] { color: white !important; border-bottom: 2px solid var(--orange) !important; }
.chart-panel { height: 100%; }
.footer { border-top: 1px solid var(--line); margin-top: 2.6rem; padding: .9rem .15rem; color: #858B8D; font-size: .62rem; display: flex; justify-content: space-between; gap: 1rem; }
@media (max-width: 800px) {
  .block-container { padding-left: 1rem; padding-right: 1rem; }
  .block-container:before, .block-container:after { inset: 4px; border-radius: 17px; }
  .masthead { margin-bottom: 1.2rem; }
  .mast-right { font-size: .5rem; }
  .hero-title { font-size: clamp(2.45rem, 12vw, 4.2rem); }
  .page-head { align-items: flex-start; flex-direction: column; }
  .pipeline { gap: .3rem; }
  .pipeline-link { width: 9px; }
  .footer { flex-direction: column; }
}
@media (prefers-reduced-motion: reduce) { *, *:before, *:after { transition-duration: .01ms !important; animation-duration: .01ms !important; scroll-behavior: auto !important; } }
"""


def apply_theme(st) -> None:
    """Injecte le thème commun à toutes les pages."""
    st.markdown(f"<style>{CSS}</style>", unsafe_allow_html=True)
