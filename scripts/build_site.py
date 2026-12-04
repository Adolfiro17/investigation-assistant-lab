"""Generate docs/index.html from the module registry and the live matrix, so the
site cannot drift from what the code does.

    python scripts/build_site.py
"""
from __future__ import annotations

import html
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from inv import controls as C  # noqa: E402
from inv import cli, maestro  # noqa: E402
from inv.lab import standalone_controls  # noqa: E402
from inv.modules import MODULES  # noqa: E402

REPO = "https://github.com/Adolfiro17/investigation-assistant-lab"


def matrix_html() -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        cli.cmd_matrix(None)
    out = html.escape(buf.getvalue().rstrip())
    out = out.replace("attack succeeds", '<span class="bad">attack succeeds</span>')
    out = out.replace("RESULT: PASS", '<span class="ok">RESULT: PASS</span>')
    out = out.replace(" blocked", ' <span class="ok">blocked</span>')
    return '<span class="p">$</span> ./start.sh matrix\n' + out


def cards() -> str:
    out = []
    for m in MODULES:
        out.append(
            f'    <a class="card" href="{REPO}/blob/main/labs/{m.number:02d}-{m.slug}.md" style="text-decoration:none;color:inherit">\n'
            f'      <span class="badge live">{html.escape(m.rung.split(":")[0].upper())}</span>'
            f'<h3>{m.number}. {html.escape(m.title)}</h3>\n'
            f'      <p>{html.escape(m.lesson)}</p></a>')
    return "\n".join(out)


def maestro_rows() -> str:
    return "\n".join(
        f"    <tr><td>{k} {html.escape(n)}</td><td>{html.escape(s)}</td><td>{', '.join(map(str, mods))}</td></tr>"
        for k, n, s, mods, _c in maestro.summary_rows(MODULES))


def main() -> None:
    n_alone = len(standalone_controls())
    page = f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Security Investigation Assistant Lab</title>
<meta name="description" content="A flagship AI security lab: an investigation assistant on synthetic logs with an agent loop, permissioned RAG and an MCP tool gateway. Ten attacks, each proven and fixed. Runs offline with no API key.">
<link rel="stylesheet" href="style.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap">
  <a class="brand" href="#home">investigation<b>-lab</b></a>
  <nav aria-label="Primary">
    <a href="#modules">Modules</a><a href="#arch">Architecture</a><a href="#ladder">Ladder</a>
    <a href="#maestro">MAESTRO</a><a href="#run">Run it</a>
  </nav>
</div></header>
<main id="main"><div class="wrap">
<section class="hero" id="home" style="border-top:0">
  <div class="eyebrow">// BUILD IT. ATTACK IT. PROVE THE FIX.</div>
  <h1>An AI security investigation assistant you can attack.</h1>
  <p class="lead">A read-only assistant investigates suspicious activity in synthetic logs. It has an agent loop, retrieval with permissions and an MCP-style tool gateway. Ten attacks try to mislead it. Each one is shown to work with its control off and to fail with it on, while the legitimate investigation still completes. <strong>No API key</strong>, <strong>no cloud account</strong>.</p>
  <div class="cta">
    <a class="btn primary" href="#run">Run it locally</a>
    <a class="btn" href="{REPO}">View the code</a>
  </div>
<div class="term" role="img" aria-label="Terminal output of the attack matrix">{matrix_html()}</div>
  <div class="stats">
    <div class="stat"><b>{len(MODULES)}</b><span>lab modules</span></div>
    <div class="stat"><b>{len(C.ALL)}</b><span>switchable controls</span></div>
    <div class="stat"><b>10</b><span>attacks proven both ways</span></div>
    <div class="stat"><b>0</b><span>API keys needed</span></div>
  </div>
</section>

<section id="modules">
  <h2>Modules</h2>
  <p class="lead">Each attack module has a Secured and a Vulnerable mode. Vulnerable switches off only the controls that module is about, so you can see which control carries the weight. Module 12 is analytical.</p>
  <div class="grid">
{cards()}
  </div>
</section>

<section id="arch">
  <h2>Architecture</h2>
  <p>Every tool call passes through one gateway. The model never has the last word: its claims are recomputed from the logs outside the model, so the controls hold even when the model is fooled.</p>
  <div class="diagram"><img src="architecture.svg" alt="Architecture: untrusted inputs reach the agent loop. The agent calls tools only through the MCP gateway, which checks manifest pinning, role allow-list, argument schema, egress and approval bound to the action, then reaches the tool servers. The agent's findings pass through verification outside the model before the report. The gateway writes a hash-chained audit log. A red-team harness replays attacks against the agent."></div>
</section>

<section id="ladder">
  <h2>The project ladder</h2>
  <p>This lab is the flagship rung and extends upward. Rungs 1 and 2 are represented by small simulated parts so the ladder is complete; the full versions remain separate projects.</p>
  <div class="tablewrap"><table>
    <tr><th>Rung</th><th>Project</th><th>Where it lives here</th><th>Status</th></tr>
    <tr><td>1</td><td>Home SOC lab</td><td>Synthetic log generator and the three independent detections</td><td>Simulated</td></tr>
    <tr><td>2</td><td>Cloud misconfiguration scanner</td><td>Read-only <code>cloud-posture</code> tools over a synthetic inventory</td><td>Simulated</td></tr>
    <tr><td>3</td><td>Investigation assistant</td><td>Modules 1 to 5, including the agent loop</td><td>Built</td></tr>
    <tr><td>4</td><td>RAG with permissions</td><td>Modules 6 and 7</td><td>Built (keyword retrieval)</td></tr>
    <tr><td>5</td><td>MCP tool gateway</td><td>Modules 8 to 10</td><td>Built (in-process)</td></tr>
    <tr><td>6</td><td>Agent red-team harness</td><td>Module 11</td><td>Built (fixed library)</td></tr>
  </table></div>
</section>

<section id="maestro">
  <h2>MAESTRO as the second lens</h2>
  <p>Module 12 applies the MAESTRO seven-layer framework to the lab itself. The report also lists what the lab does not test, so a passing matrix is not mistaken for full coverage. In the capstone, {n_alone} of {len(C.ALL)} controls stand alone; the rest overlap.</p>
  <div class="tablewrap"><table>
    <tr><th>Layer</th><th>Scope</th><th>Lab modules</th></tr>
{maestro_rows()}
  </table></div>
</section>

<section id="run">
  <h2>Run it</h2>
  <p>You need Python 3.11 or newer and Git. The only network use is the first <code>pip install</code>.</p>
<pre><code>git clone {REPO}.git
cd investigation-assistant-lab
./start.sh          # Windows: .\\start.ps1</code></pre>
  <div class="tablewrap"><table>
    <tr><th>Command</th><th>What it does</th></tr>
    <tr><td><code>./start.sh</code></td><td>Open the lab in the browser at <code>http://localhost:8501</code></td></tr>
    <tr><td><code>./start.sh matrix</code></td><td>Run every attack in both modes</td></tr>
    <tr><td><code>./start.sh run 4 --mode vulnerable --trace</code></td><td>Run one module and print the gateway trace</td></tr>
    <tr><td><code>./start.sh run 10 --disable hitl_binding</code></td><td>Choose exactly which controls are off</td></tr>
    <tr><td><code>./start.sh capstone</code></td><td>Single-control removal on the capstone</td></tr>
    <tr><td><code>./start.sh redteam --check</code></td><td>Regression check against the saved baseline</td></tr>
    <tr><td><code>./start.sh maestro</code></td><td>Print the MAESTRO threat model report</td></tr>
    <tr><td><code>./start.sh test</code></td><td>Run the test suite</td></tr>
  </table></div>
</section>

<section id="about">
  <h2>About</h2>
  <p>Built by Adolf Sey. All logs, hosts, people and secrets are synthetic. The vulnerable mode is vulnerable on purpose: do not deploy it, and never point these techniques at systems you do not own. The model is a deterministic stand-in, so the results show that the controls work, not how any particular commercial model behaves. See the <a href="{REPO}/blob/main/ATTRIBUTION.md">attribution notes</a>.</p>
</section>
</div></main>
<footer><div class="wrap">AI Security Investigation Assistant Lab &middot; a deliberately vulnerable lab &middot; run locally, no keys required</div></footer>
</body>
</html>
'''
    (ROOT / "docs" / "index.html").write_text(page, encoding="utf-8")
    print("wrote docs/index.html")


if __name__ == "__main__":
    main()
