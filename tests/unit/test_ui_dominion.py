"""The DOMINION console (ADR-0019, #523): five screens, SOC and NOC coequal,
no invented state or value, every former detail card still placed.

The page's browser rules (text only, CSP, labels, polling, handoff) are tested
by the existing UI tests; these are the checks that belong to the design.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STATIC = REPO / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static"


def test_seven_screens_with_soc_and_noc_side_by_side():
    """The rail of the field console (owner, 2026-12-12): ダッシュボード first, then SOC,
    NOC, 連携ループ, 持続 and 復旧, and M.I.O. 設定 last, its own screen as on the field
    console (ADR-0028 D6 c). The dashboard keeps the id `integrated`."""
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    tabs = re.findall(r'role="tab" id="tab-([a-z]+)"', page)
    assert tabs == ["integrated", "soc", "noc", "loop", "sustainment", "recovery", "mio"]
    panels = re.findall(r'role="tabpanel" id="panel-([a-z]+)"', page)
    assert panels == tabs
    labels = json.loads((STATIC / "labels.json").read_text(encoding="utf-8"))
    assert list(labels["sections"]) == tabs
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    assert ("var SCREENS = { integrated: integrated, soc: soc, noc: noc, loop: loopScreen, sustainment: sustainment, recovery: recovery,\n"
            "    mio: mioScreen };") in script
    # SOC and NOC digests share one two-column row on the integrated screen.
    assert "add(twin, socDigest(), nocDigest());" in script
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert ".twin { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr));" in css


def test_every_read_model_screen_and_source_has_a_place():
    """`ui-model/1` names the shipped screens in `next`; each lands on one of the five."""
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    mapping = re.search(r"var SCREEN_OF = \{([^}]*)\}", script).group(1)
    assert set(re.findall(r"(\w+):", mapping)) == {"overview", "incidents", "knowledge", "noc", "setup", "detail"}
    from azazel_nexus import ui_model
    sources = re.search(r"var SOURCE_SCREEN = \{([^}]*)\}", script).group(1)
    named = set(re.findall(r"(\w+):", sources))
    labels = json.loads((STATIC / "labels.json").read_text(encoding="utf-8"))
    assert named == set(labels["summary"]["source"])
    assert ui_model.NEXT_CODES  # the vocabulary the mapping serves is unchanged


def test_the_shipped_cards_are_all_still_placed():
    """Every card of the former 専門情報 screen is built and placed in some detail view."""
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = script[script.index("function detailCards()"):script.index("function detailView(")]
    built = set(re.findall(r"\bc\.(\w+) = ", body))
    built |= {"observation", "gateway_observation"}  # c[entry[0]]
    built |= {"gateway_source", "gateway_send"}  # c[entry[2]]
    used = set()
    for call in re.findall(r"detailView\(panel, \"[^\"]+\", \"[^\"]+\", \[([^\]]*)\]", script):
        used |= set(re.findall(r"\bc\.(\w+)", call))
    assert built == used, (built - used, used - built)


def test_no_state_word_is_invented():
    """A badge only carries a word the label table defines (or null, shown as unknown)."""
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    labels = json.loads((STATIC / "labels.json").read_text(encoding="utf-8"))
    literal = set(re.findall(r'card\("[^"]+", "([a-z_\-]+)"', script))
    assert literal <= set(labels["words"]), literal - set(labels["words"])


def test_measured_marks_are_not_drawn_in_brand_or_state_colour():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    for rule in (r"\.bar \{[^}]*background: var\(--data\)", r"\.ring\.p-50 \{ background: conic-gradient\(var\(--data\)",
                 r"\.cop-link\.is-observed \{[^}]*var\(--data\)"):
        assert re.search(rule, css), rule
    # The owner's brand palette (2026-12-12) on the Field COP's tokens; healthy,
    # critical and unknown keep the Field COP state colours.
    for name, value in (("indigo-navy", "#182E4C"), ("titanium", "#C4C9CF"), ("carbon", "#101820"),
                        ("cyan", "#13C8E5"), ("amethyst", "#7938D9"), ("hazard", "#E9AF19")):
        assert f"--{name}: {value};" in css
    for name, value in (("bg", "var(--carbon)"), ("text", "var(--titanium)"), ("interactive", "var(--cyan)"),
                        ("warning", "var(--hazard)"), ("healthy", "#5BA99A"), ("critical", "#F87171"),
                        ("unknown", "#8290A0")):
        assert f"--fc-{name}: {value};" in css
    assert "--rail: var(--indigo-navy);" in css
    # Amethyst itself (below 3:1 on a panel) carries no meaning: only the brand rule.
    assert re.findall(r"var\(--amethyst\)", css) == ["var(--amethyst)"]


def test_no_value_is_invented_for_what_the_read_model_lacks():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    # Resource telemetry and reachability are written as not measured, not as numbers.
    assert '"未測定"' in script and '"NOT MEASURED"' not in script
    for forbidden in ("Math.random", "remaining_time", "mission_score", "sustainment_index", "battery_percent"):
        assert forbidden not in script


def test_the_preview_tool_is_fixture_only_and_loopback_only():
    tool = (REPO / "tools" / "ui_fixture_preview.py").read_text(encoding="utf-8")
    assert 'socket.create_server(("127.0.0.1", args.port)' in tool
    assert "build_app(sock, fixture=fixture," in tool
    assert "fixture=None" not in tool and "LiveSource" not in tool


# -- UI-03: guidance, audit, recovery ------------------------------------------------------------


def test_every_screen_has_deterministic_guidance_that_commands_nothing():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    for screen in ("integrated", "soc", "noc", "sustainment", "recovery"):
        assert f'guidance("{screen}")' in script, screen
    body = script[script.index("function guidance(screen)"):script.index("function auditCard()")]
    assert "運用ガイダンス（決定論・助言のみ）" in body
    assert '"決定論の案内（AI ではない）"' in body and "AI の推論ではありません" in body
    assert "これは実行の命令ではありません" in body
    # The guidance reads the model; it sends nothing and adds no control.
    for forbidden in ("request(", "fetch(", "addEventListener"):
        assert forbidden not in body, forbidden


def test_a_model_counts_as_provided_only_when_the_provider_says_available():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    assert 'provided: !!p && p.state === "available"' in script


def test_the_audit_card_shows_the_snapshot_capacity_and_withheld_fields():
    from azazel_nexus.status_view import AUDIT_CAPACITY_FIELDS
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = script[script.index("function auditCard()"):]
    body = body[:body.index("\n  }\n")]
    for field in ("chain_verified", "chain_bytes", "segments", "filesystem_free_bytes", "warn_chain_bytes",
                  "warn_free_bytes", "warning", "warning_reasons", "rate_limited_total", "rate_limit_summaries_dropped"):
        assert "c." + field in body, field
        assert field in AUDIT_CAPACITY_FIELDS or field in ("rate_limited_total",), field
    assert "伏せた項目" in body


# -- UI-05: sustainment and correlation ------------------------------------------------------------


def _body(script, start, end):
    return script[script.index(start):script.index(end)]


def test_continuity_is_seven_separate_axes_with_no_total():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "function continuityMatrix()", "function effectCards()")
    for axis in ("Nexus 自身", "防御能力", "通信経路", "任務必須サービス", "資源の制約", "観測の確度", "復旧の可能性"):
        assert f'continuityRow("{axis}"' in body, axis
    assert body.count("continuityRow(") == 7
    assert "合計した点数はありません" in body
    assert 'continuityRow("任務必須サービス", "unknown"' in body
    for forbidden in ("score", "index", "Math.min(", "reduce("):
        assert forbidden not in body, forbidden


def test_defensive_effect_and_endurance_are_not_shown_before_evidence():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "function effectCards()", "var CORRELATION_WINDOW_S")
    assert 'card("防御効果（Temporal Advantage）", "unknown"' in body
    assert 'card("継続可能時間の条件付き推定", "unknown"' in body
    assert "#513" in body and "#4" in body


def test_correlation_pairs_by_time_only_and_says_it_is_not_a_cause():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "var CORRELATION_WINDOW_S", "  function sustainment(panel)")
    assert "時間的に近いだけです" in body and "分かりません" in body
    assert "重ならないことは、無関係であることの証明ではありません" in body
    # Only observations the read model carries: incident last_seen and the latest NOC snapshot.
    assert "r.last_seen" in body and "snap.observed_at" in body


# -- ADR-0020: resource telemetry ------------------------------------------------------------------


def test_resources_are_coloured_by_the_owners_thresholds_and_never_estimated():
    """ADR-0020 amendment (owner, 2026-12-09): under 30% red, under 60% yellow, 60% or more
    green, on what is left; temperature by the CPU's own limits; unread stays grey."""
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    rules = _body(script, "var LEVEL_RED", "  function areaTone(key, status)")
    assert "var LEVEL_RED = 30, LEVEL_YELLOW = 60;" in rules
    assert 'return "unknown"; }' in rules  # a value not read is grey
    assert "100 - g.some.avg60" in rules  # pressure read as headroom
    assert "th.crit_celsius" in rules and "th.high_celsius" in rules and "tr.core_events > 0" in rules
    body = _body(script, "function resourceGroup(g)", "  function chips(items, cls)")
    assert 'var v = resourceGroup(g) ? value : "未測定";' in body
    assert "reasonText(g && g.reason_code)" in body
    for forbidden in ("score", "remaining_time", "残り時間を", "正常"):
        assert forbidden not in body, forbidden
    assert "消費が無いという意味ではありません" in body
    assert "RAPL" in body and "ACPI" in body
    assert "ADR-0020（提案中" not in script and "未承認" not in script


def test_green_is_given_only_on_stated_conditions():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "  function areaTone(key, status)", "  function awareness()")
    # service: read and fresh; security: no open incidents; network: a path observed.
    assert 'services.status === "read" && services.freshness === "fresh" ? "ok" : "unknown"' in body
    assert 'status === "no_open_incidents" ? "ok"' in body
    assert 'status === "path_observed" ? "ok"' in body
    # The reachability caveat stays beside a green network tile.
    assert "相手に届くかは確かめていません" in script


def test_the_resource_meter_is_quantized_without_inline_style():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    for n in range(21):
        assert f".hmeter .fill.lv-{n} {{ width: {n * 5}%; }}" in css
    assert re.search(r"\.hmeter \.fill \{[^}]*background: var\(--data\)", css)



# -- Field COP (ADR-0021) --------------------------------------------------------------------------


def test_field_and_detail_views_are_one_page_over_one_read_model():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    for control in ("view-field", "view-analyst", "mode-standard", "mode-day", "mode-night", "mode-focus", "mode-wall"):
        assert f'id="{control}"' in page, control
    body = _body(script, "var TONE_RANK", "  function integrated(panel)")
    # No request, no action: the views only read state.model.
    for forbidden in ("request(", "fetch(", "POST", "localStorage", "sessionStorage"):
        assert forbidden not in body, forbidden
    integrated = _body(script, "  function integrated(panel)", "  /* Host resources")
    assert "fieldCop(panel)" in integrated and 'el("div", "analyst-only")' in integrated


def test_the_field_view_invents_no_state_value_or_dependency():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "var TONE_RANK", "  function integrated(panel)")
    # A missing count is written as 未測定, and the unknowns stay listed.
    assert 'known ? String(a.value) : "未測定"' in body
    assert "まだ分かっていないこと" in body and "正常とも異常とも扱いません" in body
    assert 'unknown: "確かめられていないことがあります"' in body
    # The map's lines are the product's structure, and it says so; mission services are unobserved.
    assert "観測した依存関係ではありません" in body
    assert "依存関係も健全性も観測していません" in body
    assert 'badge("unknown")' in body
    for forbidden in ("score", "Math.random", "remaining", "健全です", "問題ありません"):
        assert forbidden not in body, forbidden
    # "正常です" only as the qualified all-green sentence.
    assert body.count("正常です") == 1 and 'ok: "確かめた範囲では、すべて正常です"' in body


def test_touch_targets_and_modes_are_declared():
    """Sizes from the 2026-12-09 measurement on the pilot (docs/dominion/field-touch-measurement.md)."""
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    assert re.search(r"\.pointer-coarse button, \.pointer-coarse select, \.pointer-coarse summary \{ min-height: 60px; \}", css)
    # Six rail rows fit the 563 px high screen only at 60 px (field console, 2026-12-10).
    assert re.search(r"\.pointer-coarse \.tabs \[role=tab\] \{[^}]*min-height: 60px", css)
    assert re.search(r"button\.field-go \{[^}]*min-height: 100px", css)
    assert re.search(r"button\.aw \{[^}]*min-height: 100px", css)
    # The pilot's Firefox reports no coarse pointer: touch points count as well.
    assert "navigator.maxTouchPoints > 0" in script
    for mode in (".mode-day {", ".mode-night {", ".mode-focus ", ".mode-wall "):
        assert mode in css, mode
    # FOCUS hides only what is calm; it never hides a fault or a warning.
    assert ".mode-focus .aw.tone-ok, .mode-focus .aw.tone-info { display: none; }" in css
    assert ".mode-focus .aw.tone-bad" not in css and ".mode-focus .aw.tone-warn" not in css


def test_a_command_is_a_guided_step_that_says_whether_it_changes_the_node():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "var STEP_GUIDE", "  /* The service-centric map:")
    from azazel_nexus.ui_model import NEXT_CODES
    for code in NEXT_CODES:
        assert code + ":" in body, code
    assert "ノードを変える操作です" in body and "読むだけの操作です" in body
    assert '/^sudo\\b/.test(item.command)' in body
    assert "誰が：" in body



# -- Icons (Lucide subset, third_party/lucide) ----------------------------------------------------


def test_the_icon_sprite_is_built_from_the_vendored_icons_and_carries_the_license():
    import subprocess
    import sys

    tool = REPO / "tools" / "ui_icon_sprite.py"
    assert subprocess.run([sys.executable, str(tool), "--check"], capture_output=True).returncode == 0
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    sprite = page[page.index("<!-- icons:begin -->"):page.index("<!-- icons:end -->")]
    assert "ISC License" in sprite and "Lucide Icons and Contributors" in sprite
    # Geometry only: no script, no style, no link out of the page.
    for forbidden in ("<script", "style=", "http://", "https://", "href=", "on"+"load", "<image", "<foreignObject"):
        assert forbidden not in sprite.split("-->", 1)[1], forbidden
    assert (REPO / "third_party" / "lucide" / "LICENSE").is_file()


def test_icons_are_decorative_and_always_sit_beside_a_word():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "  function icon(name, cls) {", "  function clear(node) {")
    assert 'svg.setAttribute("aria-hidden", "true")' in body
    assert "use.href.baseVal" in body and "return null" in body
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    for tab in ("integrated", "soc", "noc", "loop", "sustainment", "recovery", "mio"):
        start = page.index(f'id="tab-{tab}"')
        assert 'class="tab-label"' in page[start:page.index("</button>", start)], tab


def test_day_is_the_default_display_mode():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert 'view: "field", mode: "day" }' in script
    assert '<button type="button" id="mode-day" aria-pressed="true">' in page
    assert '<button type="button" id="mode-standard" aria-pressed="false">' in page
