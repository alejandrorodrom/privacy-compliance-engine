#!/usr/bin/env python3
"""Render Codex listing screenshots (1280×720) from the sanitized sample audit run.

Uses Google Chrome headless. Content is taken from real prompt text and the
example compliance-report.md — not synthetic dashboard mocks.
"""

from __future__ import annotations

import argparse
import html
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUN = ROOT / "audit-runs" / "example-sanitized"
DEFAULT_OUT = ROOT / "assets" / "screenshots"
CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")

QUESTIONNAIRE_BODY = """Before we start, choose <strong>how</strong> you want the review:

<ol>
  <li><strong>By country (local law)</strong> — rules for the country or locality you pick.
    Modules available today include European Union (GDPR), Brazil (LGPD), Peru (LPDP), and others
    from the catalog (<code>review_status: unverified</code> — investigate against official texts).</li>
  <li><strong>International standards only</strong> — ISO/IEC 27701, ISO/IEC 27001, NIST Privacy Framework,
    OWASP ASVS. Does <strong>not</strong> say whether you meet a country’s law.</li>
  <li><strong>Combined (recommended)</strong> — local law for that country/locality + those standards.</li>
</ol>

<p class="reply">Reply with <strong>1</strong>, <strong>2</strong>, or <strong>3</strong>.</p>
"""


def _chrome_bin() -> Path:
    if CHROME.is_file():
        return CHROME
    which = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if which:
        return Path(which)
    raise FileNotFoundError("Google Chrome / Chromium not found for headless screenshots")


def _shell(css: str, title: str, body: str, subtitle: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{html.escape(title)}</title>
<style>
  :root {{
    --ink: #0f241f;
    --muted: #5a6f68;
    --line: #d7e0dc;
    --panel: #ffffff;
    --bg: #eef3f0;
    --accent: #1f4d40;
    --chip: #e7f0ec;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0; padding: 0;
    width: 1280px; height: 720px;
    overflow: hidden;
    background: var(--bg);
    color: var(--ink);
    font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
  }}
  body {{
    background:
      radial-gradient(900px 420px at 12% -10%, #d9ebe3 0%, transparent 55%),
      radial-gradient(700px 380px at 100% 0%, #dfe8e4 0%, transparent 50%),
      var(--bg);
  }}
  .chrome {{
    height: 100%;
    display: grid;
    grid-template-rows: 56px 1fr;
  }}
  header {{
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 0 28px;
    background: var(--accent);
    color: #f4faf7;
    font-weight: 600;
    letter-spacing: 0.01em;
  }}
  header .mark {{
    width: 28px; height: 28px; border-radius: 6px;
    background: #cfe4db; color: var(--accent);
    display: grid; place-items: center; font-size: 14px;
  }}
  main {{
    padding: 28px 36px 32px;
  }}
  .panel {{
    height: 100%;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 28px 32px;
    box-shadow: 0 18px 40px rgba(15, 36, 31, 0.06);
    display: flex;
    flex-direction: column;
    gap: 16px;
  }}
  .eyebrow {{
    color: var(--muted);
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }}
  h1 {{
    margin: 0;
    font-size: 28px;
    line-height: 1.2;
    font-weight: 650;
  }}
  .sub {{
    margin: 0;
    color: var(--muted);
    font-size: 15px;
  }}
  .bubble {{
    margin-top: 4px;
    background: #f7faf8;
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 18px 20px;
    font-size: 15.5px;
    line-height: 1.45;
    flex: 1;
  }}
  .bubble ol {{ margin: 12px 0 0 1.1em; padding: 0; }}
  .bubble li {{ margin: 0.45em 0; }}
  .reply {{ margin: 14px 0 0; font-weight: 560; }}
  .path {{
    font-family: "IBM Plex Mono", ui-monospace, monospace;
    font-size: 13px;
    color: var(--muted);
  }}
  .md {{
    flex: 1;
    overflow: hidden;
    font-family: "IBM Plex Mono", ui-monospace, monospace;
    font-size: 13.5px;
    line-height: 1.42;
    white-space: pre-wrap;
    background: #f7faf8;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 16px 18px;
  }}
  .chips {{
    display: flex; gap: 8px; flex-wrap: wrap;
  }}
  .chip {{
    background: var(--chip);
    border: 1px solid var(--line);
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 12px;
    color: var(--accent);
  }}
  footer {{
    margin-top: auto;
    color: var(--muted);
    font-size: 12.5px;
  }}
  code {{ font-family: "IBM Plex Mono", ui-monospace, monospace; font-size: 0.95em; }}
</style>
</head>
<body>
  <div class="chrome">
    <header>
      <div class="mark">P</div>
      <div>Global Privacy Compliance Auditor</div>
    </header>
    <main>
      <section class="panel">
        <div class="eyebrow">{html.escape(subtitle)}</div>
        <h1>{html.escape(title)}</h1>
        {body}
        <footer>Not legal advice · Not certification · Catalog entries are unverified research aids</footer>
      </section>
    </main>
  </div>
</body>
</html>
"""


def _questionnaire_html() -> str:
    body = f'<p class="sub">Chat language follows the user. Numbered options stay 1 / 2 / 3.</p><div class="bubble">{QUESTIONNAIRE_BODY}</div>'
    return _shell(
        "",
        "Initial questionnaire",
        body,
        "Agent skill · mode selection",
    )


def _report_html(report_md: str, run_rel: str) -> str:
    # Keep the first viewport readable: executive + priority block.
    lines = report_md.splitlines()
    clipped: list[str] = []
    for line in lines:
        clipped.append(line)
        if len("\n".join(clipped)) > 1600:
            clipped.append("…")
            break
    text = html.escape("\n".join(clipped))
    body = f"""
      <p class="sub">Artifacts stay in the audited repo. Missing platform evidence is not a product gap.</p>
      <div class="path">{html.escape(run_rel)}/compliance-report.md</div>
      <div class="chips">
        <span class="chip">real sample run</span>
        <span class="chip">not_collected ≠ gap</span>
        <span class="chip">eu-gdpr · unverified</span>
      </div>
      <pre class="md">{text}</pre>
    """
    return _shell("", "compliance-report.md", body, "Sanitized example audit run")


def _screenshot(chrome: Path, html_path: Path, png_path: Path) -> None:
    png_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(chrome),
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--force-device-scale-factor=1",
        f"--screenshot={png_path}",
        "--window-size=1280,720",
        html_path.resolve().as_uri(),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not png_path.is_file():
        raise RuntimeError(
            f"Chrome screenshot failed ({proc.returncode}): {proc.stderr or proc.stdout}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", default=str(DEFAULT_RUN))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT))
    args = parser.parse_args()
    run_dir = Path(args.run_dir).expanduser().resolve()
    out_dir = Path(args.out_dir).expanduser().resolve()
    report = run_dir / "compliance-report.md"
    if not report.is_file():
        raise SystemExit(f"Missing report: {report} (run scripts/rebuild_sample_audit_run.py first)")

    chrome = _chrome_bin()
    with tempfile.TemporaryDirectory(prefix="privacy-screenshots-") as tmp:
        tmp_path = Path(tmp)
        q_html = tmp_path / "questionnaire.html"
        r_html = tmp_path / "report.html"
        q_html.write_text(_questionnaire_html(), encoding="utf-8")
        rel = "audit-runs/example-sanitized"
        r_html.write_text(_report_html(report.read_text(encoding="utf-8"), rel), encoding="utf-8")
        _screenshot(chrome, q_html, out_dir / "questionnaire.png")
        _screenshot(chrome, r_html, out_dir / "compliance-report.png")
    print(out_dir / "questionnaire.png")
    print(out_dir / "compliance-report.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
