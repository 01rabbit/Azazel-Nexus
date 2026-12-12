"""The OBSIDIAN console (ADR-0019, #523): five screens, SOC and NOC coequal,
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


def test_five_screens_with_soc_and_noc_side_by_side():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    tabs = re.findall(r'role="tab" id="tab-([a-z]+)"', page)
    assert tabs == ["integrated", "soc", "noc", "sustainment", "recovery"]
    panels = re.findall(r'role="tabpanel" id="panel-([a-z]+)"', page)
    assert panels == tabs
    labels = json.loads((STATIC / "labels.json").read_text(encoding="utf-8"))
    assert list(labels["sections"]) == tabs
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "var SCREENS = { integrated: integrated, soc: soc, noc: noc, sustainment: sustainment, recovery: recovery };" in script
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
    # The owner's brand palette (2026-12-12) and the state colours it keeps.
    for name, value in (("indigo-navy", "#182E4C"), ("titanium", "#C4C9CF"), ("carbon", "#101820"),
                        ("cyan", "#13C8E5"), ("amethyst", "#7938D9"), ("hazard", "#E9AF19"),
                        ("crimson", "#D74949"), ("emerald", "#4ADE80"),
                        ("silver", "#E5E7EB"), ("slate", "#9CA3AF")):
        assert f"--{name}: {value};" in css
    # Brand is never a state: no state token is drawn in a brand colour, and
    # Amethyst (below 3:1 on a card) carries no meaning, only the brand rule.
    assert "--warn: var(--hazard);" in css and "--accent: var(--cyan);" in css
    assert re.findall(r"var\(--amethyst\)", css) == ["var(--amethyst)"]
    assert "--brand-rule: linear-gradient(90deg, var(--cyan), var(--amethyst));" in css


def test_no_value_is_invented_for_what_the_read_model_lacks():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    # Resource telemetry and reachability are written as not measured, not as numbers.
    assert '"NOT MEASURED"' in script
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
    assert '"MODEL NOT PROVIDED"' in body and "AI の推論ではありません" in body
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


def test_resources_are_shown_as_read_with_no_threshold_or_estimate():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    body = _body(script, "function resourceGroup(g)", "  function chips(items, cls)")
    # A group that was not read says so with its reason, never a number.
    assert 'var v = resourceGroup(g) ? value : "NOT MEASURED";' in body
    assert "reasonText(g && g.reason_code)" in body
    assert 'section("resources")' in body
    for forbidden in ("score", "remaining", "残り時間を", "> 80", ">= 90", "\"warn\"", "\"bad\"", "正常"):
        assert forbidden not in body, forbidden
    # power_now 0 on AC is not "no consumption".
    assert "消費が無いという意味ではありません" in body
    assert "RAPL" in body and "ACPI" in body
    assert "ADR-0020（提案中" not in script and "未承認" not in script


def test_the_resource_meter_is_quantized_without_inline_style():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    for n in range(21):
        assert f".hmeter .fill.lv-{n} {{ width: {n * 5}%; }}" in css
    assert re.search(r"\.hmeter \.fill \{[^}]*background: var\(--data\)", css)
