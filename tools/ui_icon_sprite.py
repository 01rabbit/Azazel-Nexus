#!/usr/bin/env python3
"""Build the operator UI's inline icon sprite from the vendored Lucide subset.

    python3 tools/ui_icon_sprite.py          # rewrite the sprite in index.html
    python3 tools/ui_icon_sprite.py --check  # exit 1 if index.html differs

The sprite is a hidden ``<svg>`` of ``<symbol id="i-<name>">`` placed between
two markers in ``ui_static/index.html``. Only geometry is copied (the
elements and attributes listed below); anything else in a source file stops
the tool, so nothing but shapes reaches the page. The license text of the
icon set is kept as a comment beside the sprite, as the ISC and MIT notices
ask. The page stays at its four static files and loads nothing from outside.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ICON_DIR = REPO / "third_party" / "lucide" / "icons"
LICENSE = REPO / "third_party" / "lucide" / "LICENSE"
INDEX = REPO / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "index.html"
BEGIN, END = "<!-- icons:begin -->", "<!-- icons:end -->"

ICONS = (
    "activity", "battery-medium", "chevron-right", "circle-check", "circle-help", "clock",
    "crosshair", "eye", "file-down", "gauge", "info", "layout-dashboard", "life-buoy",
    "list-checks", "lock", "monitor", "moon", "network", "octagon-x", "send", "server",
    "settings", "shield", "shield-alert", "sun", "terminal", "triangle-alert", "user",
    "user-cog", "wifi-off",
)
SVG_NS = "http://www.w3.org/2000/svg"
SHAPES = {
    "path": ("d",),
    "circle": ("cx", "cy", "r"),
    "ellipse": ("cx", "cy", "rx", "ry"),
    "rect": ("x", "y", "width", "height", "rx", "ry"),
    "line": ("x1", "y1", "x2", "y2"),
    "polyline": ("points",),
    "polygon": ("points",),
}


def symbol(name: str) -> str:
    root = ET.parse(ICON_DIR / f"{name}.svg").getroot()
    if root.tag != f"{{{SVG_NS}}}svg" or root.get("viewBox") != "0 0 24 24":
        raise SystemExit(f"{name}: not a 24x24 svg")
    parts = []
    for child in root:
        tag = child.tag.replace(f"{{{SVG_NS}}}", "")
        if tag not in SHAPES:
            raise SystemExit(f"{name}: unexpected element {tag}")
        extra = set(child.attrib) - set(SHAPES[tag])
        if extra or len(child):
            raise SystemExit(f"{name}: unexpected attribute or child in {tag}: {sorted(extra)}")
        attrs = " ".join(f'{key}="{child.get(key)}"' for key in SHAPES[tag] if child.get(key) is not None)
        parts.append(f"<{tag} {attrs}/>")
    return f'<symbol id="i-{name}" viewBox="0 0 24 24">{"".join(parts)}</symbol>'


def sprite() -> str:
    notice = LICENSE.read_text(encoding="utf-8").strip().replace("--", "- -")
    symbols = "\n".join(symbol(name) for name in ICONS)
    return (f"{BEGIN}\n<!-- Icons: Lucide 1.89.0 (lucide-static), a subset; see third_party/lucide.\n"
            f"{notice}\n-->\n"
            f'<svg class="sprite" aria-hidden="true" focusable="false">\n{symbols}\n</svg>\n{END}')


def render(page: str) -> str:
    start, end = page.index(BEGIN), page.index(END) + len(END)
    return page[:start] + sprite() + page[end:]


def main(argv) -> int:
    page = INDEX.read_text(encoding="utf-8")
    wanted = render(page)
    if "--check" in argv:
        if wanted != page:
            print("index.html: the icon sprite differs from tools/ui_icon_sprite.py", file=sys.stderr)
            return 1
        return 0
    INDEX.write_text(wanted, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
