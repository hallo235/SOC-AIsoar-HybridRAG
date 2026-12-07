"""Render every ```mermaid block of the given Markdown files to PNG (docs/final_submission/figures/mmd_<sha>.png).

    python render_mermaid.py <mermaid.min.js> <file.md> [<file.md> ...]

Needs Playwright with Microsoft Edge. The file name is the SHA-256 of the diagram source, so the DOCX builder finds the
image of a block without any index bookkeeping and an unchanged diagram is not re-rendered.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parents[1] / "figures"
BLOCK = re.compile(r"```mermaid\n(.*?)```", re.S)


def key(src: str) -> str:
    return hashlib.sha256(src.strip().encode("utf-8")).hexdigest()[:16]


def main() -> int:
    lib = Path(sys.argv[1]).resolve()
    blocks = []
    for md in sys.argv[2:]:
        blocks += [b for b in BLOCK.findall(Path(md).read_text(encoding="utf-8"))]
    OUT.mkdir(parents=True, exist_ok=True)
    todo = [b for b in blocks if not (OUT / f"mmd_{key(b)}.png").exists()]
    print(f"{len(blocks)} diagrams, {len(todo)} to render")
    if not todo:
        return 0
    with sync_playwright() as p:
        br = p.chromium.launch(channel="msedge", headless=True)
        pg = br.new_page(viewport={"width": 1400, "height": 1000}, device_scale_factor=2)
        pg.set_content("<html><body style='margin:0;background:#fff'><div id='d'></div></body></html>")
        pg.add_script_tag(path=str(lib))
        # natural size (useMaxWidth false) and a large font: the PNG is scaled to the 16 cm text width of an A4 page,
        # so a diagram wider than ~1150 CSS px would print below 8 pt.
        pg.evaluate("""() => mermaid.initialize({startOnLoad: false, theme: 'neutral', securityLevel: 'strict',
            fontFamily: 'Arial', themeVariables: {fontSize: '18px'},
            flowchart: {htmlLabels: true, curve: 'basis', useMaxWidth: false, nodeSpacing: 30, rankSpacing: 40},
            sequence: {useMaxWidth: false, wrap: true, width: 130, actorMargin: 25, messageMargin: 28,
                       actorFontSize: 16, messageFontSize: 16, noteFontSize: 15, boxMargin: 6, diagramMarginX: 10},
            er: {useMaxWidth: false, fontSize: 16}})""")
        for i, src in enumerate(todo):
            svg = pg.evaluate("async ([id, s]) => (await mermaid.render(id, s)).svg", [f"m{i}", src])
            pg.evaluate("s => { document.getElementById('d').innerHTML = s; }", svg)
            el = pg.locator("#d svg")
            el.evaluate("e => { e.style.maxWidth = 'none'; e.style.background = '#fff'; }")
            el.screenshot(path=str(OUT / f"mmd_{key(src)}.png"), omit_background=False)
            print("rendered", f"mmd_{key(src)}.png", json.dumps(src.splitlines()[0]))
        br.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
