"""Disposable offline Chromium only. See BROWSER.md."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import os
import sys

from playwright.sync_api import expect, sync_playwright

STATIC = Path(__file__).resolve().parents[2] / "runtime/src/azazel_nexus_runtime/ui_static"
ORIGIN = "https://console.invalid"
FILES = {"/static/logo.png": "logo.png", "/static/sidebar-logo.png": "sidebar-logo.png",
         "/": "index.html", "/static/app.css": "app.css",
         "/static/app.js": "app.js", "/static/labels.json": "labels.json"}
OPS = {"/api/ops/" + name for name in ("net-state", "bw-state", "recommission-state")}
OBSERVED = dict(status="observed", contacts=2, redirected_contacts=1, login_attempts=3,
                detail="SENSITIVE_FIXTURE", by_service={}, by_outcome={})
CASES = [
    (OBSERVED, "接触 2 件 ／ 誘導経由 1 件 ／ ログイン試行 3 件"),
    (dict(OBSERVED, status="unavailable", reason_code="ui_copy_stale"), "未確認"),
    (dict(OBSERVED, contacts=0, redirected_contacts=0, login_attempts=0), "接触 0 件"),
    (dict(OBSERVED, redirected_contacts=3), "未確認"),
    (dict(OBSERVED, contacts=True), "未確認"),
    (dict(OBSERVED, status="absent"), "未確認"),
    (OBSERVED, "接触 2 件"),
]


def exercise(browser, output, width, mode):
    context = browser.new_context(viewport={"width": width, "height": 900},
                                  service_workers="block", locale="ja-JP")
    errors, fetched = [], set()
    sample = OBSERVED

    def mock(route):
        req = route.request
        path = req.url.removeprefix(ORIGIN)
        if req.method != "GET" or not req.url.startswith(ORIGIN + "/"):
            errors.append("unexpected destination or method")
            return route.abort()
        fetched.add(path)
        if path in FILES:
            return route.fulfill(path=STATIC / FILES[path])
        if path == "/api/session":
            return route.fulfill(json={"authenticated": True, "csrf": "mock"})
        if path in OPS:
            return route.fulfill(status=403, json={})
        if path == "/api/view":
            return route.fulfill(json={
                "schema": "azazel-nexus/ui-model/1", "origin": {"kind": "fixture"},
                "summary": {}, "pending": {}, "authority": {}, "setup": {"steps": []},
                "sections": {"decoy_records": sample},
            })
        errors.append("unexpected route")
        route.abort()

    context.route("**/*", mock)
    page = context.new_page()
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.set_default_timeout(6000)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    page.clock.install(time=start)
    page.clock.pause_at(start + timedelta(seconds=1))
    page.goto(ORIGIN + "/#integrated")
    page.locator("#view-analyst").evaluate("b => b.click()")
    expect(page.locator("#view-analyst")).to_have_attribute("aria-pressed", "true")
    page.locator("#mode-" + mode).evaluate("b => b.click()")
    card = page.locator('[data-continuity="management"]')
    expect(card).to_be_visible()
    for i, (sample, expected) in enumerate(CASES):
        if i:
            with page.expect_response(ORIGIN + "/api/view"):
                page.clock.fast_forward(5100)
        expect(card.locator("dd").first).to_contain_text(expected)
        expect(card.locator("dd")).to_have_count(7)
        for row in range(1, 7):
            expect(card.locator("dd").nth(row)).to_have_text("未確認")
        assert "SENSITIVE_FIXTURE" not in page.locator("body").text_content()
        assert card.evaluate("c => c.scrollWidth <= c.clientWidth + 1")
        assert card.locator("button, a, form").count() == 0
        assert not errors, errors
        page.screenshot(path=output / f"{width}-{mode}-{i}.png", full_page=True, animations="disabled")
    assert FILES.keys() <= fetched
    assert not errors, errors
    context.close()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    folder = Path(sys.argv[1])
    folder.mkdir(mode=0o700)
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH")) as chromium:
            print(chromium.version)
            for width in (1440, 390):
                for mode in ("day", "night"):
                    exercise(chromium, folder, width, mode)
