"""The OBSIDIAN design prototype (#523 UI-01) keeps the shipped UI's browser rules.

The prototype in `prototypes/obsidian/` is not shipped: the runtime package
still serves `ui_static/`, and nothing installed refers to the prototype. It is
held to the same static checks as the shipped page, by running those tests
against its four files, plus the checks that are its own: five screens with
SOC and NOC side by side, no made-up state word, and isolation from the
runtime.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import test_ui_labels_and_open_state as shipped_labels
import test_ui_serve as shipped

REPO = Path(__file__).resolve().parents[2]
PROTOTYPE = REPO / "prototypes" / "obsidian"
UI_STATIC = REPO / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static"
ASSETS = ("index.html", "app.css", "app.js", "labels.json")

#: The shipped page's static tests that read only the four files (and the
#: repository's fixtures). The ones that start a server, read units or the
#: installed package are about the server, which the prototype does not change.
#: `test_storage_is_a_table_and_direct_and_snapshot_cards_say_where_they_read`
#: pins the shipped card titles of two screens the prototype merges; its
#: substance is checked below.
SHIPPED_STATIC_TESTS = (
    "test_the_page_script_writes_text_only",
    "test_the_page_has_no_inline_code_style_or_outside_resource",
    "test_nested_tables_stack_and_times_are_shown_as_times",
    "test_unknown_unmeasured_and_stale_words_are_never_healthy",
    "test_the_mio_liveness_words_are_labelled_and_never_healthy",
    "test_a_future_observation_reaches_the_page_without_a_period",
    "test_every_word_of_the_vocabulary_has_a_label",
    "test_every_status_word_a_read_model_scenario_produces_has_a_label",
    "test_every_reason_code_in_the_demo_has_a_label",
    "test_the_page_labels_exactly_the_keys_these_tests_check",
    "test_every_word_and_code_of_the_operator_and_noc_sections_has_a_label",
    "test_every_field_name_a_card_shows_has_a_japanese_label",
    "test_fixed_english_sentences_have_a_japanese_rendering",
    "test_citation_and_bundle_display_fields_are_labelled_and_never_healthy",
)

#: The stub-DOM and source checks of the page's polling, login and handoff.
#: Not run here: `test_names_are_distinct` (the shipped tab names; the
#: prototype's are checked below) and `test_handoff_card_behaviour_in_a_stub_dom`
#: (its harness builds the shipped tab ids and expects the card layout by
#: default). The handoff code itself is checked to be the shipped code below.
SHIPPED_PAGE_TESTS = (
    "test_open_state_kept_and_dropped",
    "test_model_free_display_is_not_called_failure",
    "test_show_login_clears_panels_and_live_text",
    "test_non_200_never_keeps_protected_content_on_refusal_and_never_advances_success_time",
    "test_late_responses_are_dropped_by_a_generation_counter",
    "test_failure_text_is_fixed_and_never_shows_a_body_or_exception",
    "test_handoff_card_uses_epoch_seq_and_labels",
    "test_handoff_save_uses_server_strings_and_checks_digest",
    "test_knowledge_dependency_vocabulary_is_labelled",
    "test_incident_state_and_denied_labels_are_defined_and_apart_from_generic_words",
)


def _call(module, name, request):
    test = getattr(module, name)
    marks = getattr(test, "pytestmark", [])
    if any(mark.name == "parametrize" for mark in marks):
        pytest.skip("parametrized in the shipped module; run there with the prototype path")
    names = test.__code__.co_varnames[:test.__code__.co_argcount]
    test(**{arg: request.getfixturevalue(arg) for arg in names})


@pytest.mark.parametrize("name", SHIPPED_STATIC_TESTS)
def test_the_shipped_static_checks_hold_for_the_prototype(name, request, monkeypatch):
    monkeypatch.setattr(shipped, "STATIC", PROTOTYPE)
    _call(shipped, name, request)


@pytest.mark.parametrize("name", SHIPPED_PAGE_TESTS)
def test_the_shipped_page_checks_hold_for_the_prototype(name, request, monkeypatch):
    monkeypatch.setattr(shipped_labels, "STATIC", PROTOTYPE)
    _call(shipped_labels, name, request)


@pytest.mark.parametrize("mode", ["", "start_retry", "unauth", "soc_state", "observation_freshness"])
def test_the_prototype_polls_like_the_shipped_page(mode, tmp_path, monkeypatch):
    monkeypatch.setattr(shipped_labels, "STATIC", PROTOTYPE)
    monkeypatch.setenv("UI_PANELS", "integrated,soc,noc,sustainment,recovery")
    # The Edge card (commissioning) is on SOC, the observation card on NOC.
    monkeypatch.setenv("UI_OBSERVATION_PANELS", "soc,noc")
    monkeypatch.setenv("UI_SOC_PANEL", "soc")
    monkeypatch.setenv("UI_LAYOUT_ON", "全件をカードで表示")
    monkeypatch.setenv("UI_LAYOUT_OFF", "一覧表に戻す")
    monkeypatch.setenv("UI_TABLE_BY_DEFAULT", "1")
    shipped_labels.test_poll_behaviour_against_a_stub_dom(tmp_path, mode)


HANDOFF_FUNCTIONS = ("saveBlob", "sha256Hex", "verifyHandoff", "fetchHandoff", "rowBindingId",
                     "isoSeconds", "handoffMatch", "handoffCard")


def _function(script, name):
    start = script.index(f"  function {name}(")
    end = script.index("\n  }\n", start)
    return script[start:end]


def test_the_handoff_code_is_the_shipped_code():
    """Evidence handoff (fetch, digest check, save) is reused byte for byte."""
    ours = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
    theirs = (UI_STATIC / "app.js").read_text(encoding="utf-8")
    for name in HANDOFF_FUNCTIONS:
        assert _function(ours, name) == _function(theirs, name), name


def test_storage_is_a_table_and_direct_and_snapshot_cards_say_where_they_read():
    script = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
    assert 'storageCard("保存容量", storage)' in script
    assert "function humanBytes(" in script
    # The helper, the M.I.O. pair (SOC) and the Knowledge Lite pair (SOC); the
    # shipped page drew the Knowledge pair twice (detail and Knowledge screens).
    assert script.count("pairNotes(") >= 3
    labels = json.loads((PROTOTYPE / "labels.json").read_text(encoding="utf-8"))
    assert "この情報源" in labels["reasons"]["access_permission_denied"]


def test_five_screens_with_soc_and_noc_side_by_side():
    page = (PROTOTYPE / "index.html").read_text(encoding="utf-8")
    tabs = re.findall(r'role="tab" id="tab-([a-z]+)"', page)
    assert tabs == ["integrated", "soc", "noc", "sustainment", "recovery"]
    panels = re.findall(r'role="tabpanel" id="panel-([a-z]+)"', page)
    assert panels == tabs
    labels = json.loads((PROTOTYPE / "labels.json").read_text(encoding="utf-8"))
    assert list(labels["sections"]) == tabs
    script = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
    assert "var SCREENS = { integrated: integrated, soc: soc, noc: noc, sustainment: sustainment, recovery: recovery };" in script
    # SOC and NOC digests share one two-column row on the integrated screen.
    assert "add(twin, socDigest(), nocDigest());" in script
    css = (PROTOTYPE / "app.css").read_text(encoding="utf-8")
    assert ".twin { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr));" in css


def test_every_read_model_screen_and_source_has_a_place():
    """`ui-model/1` names the shipped screens in `next`; each lands on one of the five."""
    script = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
    mapping = re.search(r"var SCREEN_OF = \{([^}]*)\}", script).group(1)
    assert set(re.findall(r"(\w+):", mapping)) == {"overview", "incidents", "knowledge", "noc", "setup", "detail"}
    from azazel_nexus import ui_model
    sources = re.search(r"var SOURCE_SCREEN = \{([^}]*)\}", script).group(1)
    named = set(re.findall(r"(\w+):", sources))
    labels = json.loads((PROTOTYPE / "labels.json").read_text(encoding="utf-8"))
    assert named == set(labels["summary"]["source"])
    assert ui_model.NEXT_CODES  # the vocabulary the mapping serves is unchanged


def test_the_shipped_cards_are_all_still_placed():
    """Every card of the shipped 専門情報 screen is built and placed in some detail view."""
    script = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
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
    script = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
    labels = json.loads((PROTOTYPE / "labels.json").read_text(encoding="utf-8"))
    literal = set(re.findall(r'card\("[^"]+", "([a-z_\-]+)"', script))
    assert literal <= set(labels["words"]), literal - set(labels["words"])


def test_measured_marks_are_not_drawn_in_brand_or_state_colour():
    css = (PROTOTYPE / "app.css").read_text(encoding="utf-8")
    for rule in (r"\.bar \{[^}]*background: var\(--data\)", r"\.ring\.p-50 \{ background: conic-gradient\(var\(--data\)",
                 r"\.cop-link\.is-observed \{[^}]*var\(--data\)"):
        assert re.search(rule, css), rule
    for name, value in (("obsidian", "#0B0D12"), ("graphite", "#1B202B"), ("wisteria", "#A18DCD"),
                        ("crimson", "#D74949"), ("amber", "#E3B66F"), ("emerald", "#4ADE80"),
                        ("silver", "#E5E7EB"), ("slate", "#9CA3AF")):
        assert f"--{name}: {value};" in css


def test_no_value_is_invented_for_what_the_read_model_lacks():
    script = (PROTOTYPE / "app.js").read_text(encoding="utf-8")
    # Resource telemetry and reachability are written as not measured, not as numbers.
    assert '"NOT MEASURED"' in script
    for forbidden in ("Math.random", "remaining_time", "mission_score", "sustainment_index", "battery_percent"):
        assert forbidden not in script


def test_the_prototype_is_not_shipped_and_nothing_installed_refers_to_it():
    assert sorted(p.name for p in PROTOTYPE.iterdir()) == sorted(ASSETS)
    for name in ASSETS:
        assert (UI_STATIC / name).read_bytes() != (PROTOTYPE / name).read_bytes(), name
    for tree in (REPO / "runtime" / "src", REPO / "src", REPO / "packaging"):
        for path in tree.rglob("*"):
            if path.is_file() and path.suffix in (".py", ".sh", ".service", ".socket", ".toml", ".cfg", ".in"):
                assert "prototypes/obsidian" not in path.read_text(encoding="utf-8", errors="replace"), path


def test_the_preview_tool_is_fixture_only_and_loopback_only():
    tool = (REPO / "tools" / "obsidian_prototype.py").read_text(encoding="utf-8")
    assert 'socket.create_server(("127.0.0.1", args.port)' in tool
    assert "build_app(sock, fixture=fixture," in tool
    assert "fixture=None" not in tool and "LiveSource" not in tool
