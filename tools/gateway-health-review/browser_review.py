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
READY = dict(status="ready", reason_code="unique_signed_observation_match",
             available=True, valid_for_ms=2000, protected_ethernet="none_signed")
DENIED = dict(status="commissioning_required", available=False,
              reason_code="observation_identity_changed", detail="PRIVATE_SENTINEL")
OTHER = dict(DENIED, reason_code="observation_not_commissioned")
LOST = dict(status="unavailable", available=False, reason_code="observation_watch_unavailable")
STYLE = r"""node => {
 const c = getComputedStyle(node);
 const probe = document.createElement('span');
 node.appendChild(probe);
 probe.style.color = 'var(--' + node.className.match(/tone-(\w+)/)[1] + ')';
 const expected = getComputedStyle(probe).color;
 probe.remove();
 return [c.borderLeftColor, expected, c.borderLeftStyle, c.backgroundColor];
}"""


def exercise(browser, output, width, mode):
    context = browser.new_context(viewport={"width": width, "height": 900},
                                  service_workers="block", locale="ja-JP")
    errors, fetched = [], set()
    sample = READY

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
                "sections": {"gateway_observation": sample, "observation": LOST},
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
    page.goto(ORIGIN + "/#noc")
    page.locator("#view-analyst").evaluate("b => b.click()")
    expect(page.locator("#view-analyst")).to_have_attribute("aria-pressed", "true")
    summary = page.locator('[data-focus-key="dv-noc-observation"]')
    expect(summary).to_be_visible()
    page.locator("#mode-" + mode).evaluate("b => b.click()")
    expect(page.locator("#mode-" + mode)).to_have_attribute("aria-pressed", "true")
    card = page.locator("#panel-noc article.card").filter(has_text="ゲートウェイ観測の許可")
    palette = {}

    def capture(tab, stage):
        panel = page.locator("#panel-" + tab)
        expect(panel).to_be_visible()
        assert "PRIVATE_SENTINEL" not in page.locator("body").text_content()
        if tab == "integrated" and width <= 600:
            links = panel.locator(".smap .cop-link")
            assert links.count() > 0
            assert links.evaluate_all("""nodes => nodes.every(n => {
                const css = getComputedStyle(n);
                return css.backgroundImage === 'none' && parseFloat(css.borderLeftWidth) > 0;
            })""")
        measured = page.evaluate("document.documentElement.scrollWidth")
        assert measured <= width + 1, (tab, stage, width, measured)
        assert not errors, errors
        page.screenshot(path=output / f"{width}-{mode}-{stage}-{tab}.png",
                        full_page=True, animations="disabled")

    def check(stage, tone, style, label, fact=None):
        if not summary.evaluate("s => s.parentNode.open"):
            summary.evaluate("s => s.click()")
        expect(card).to_be_visible()
        expect(card).to_contain_text(label)
        assert ("保護側APの利用可否" in card.inner_text()) == (stage in ("ready", "denied"))
        assert ("なし（署名済み）" in card.inner_text()) == (stage == "ready")
        assert card.evaluate("c => c.scrollWidth <= c.clientWidth + 1")
        if stage == "denied":
            badge = card.locator(".badge.tone-warn")
            expect(badge.locator(".mark")).to_have_text("▲")
            expect(badge).to_contain_text("観測許可なし（原因未確定）")
            assert badge.evaluate("b => parseFloat(getComputedStyle(b).borderLeftWidth) > 0")
            expect(card).not_to_contain_text("コミッショニングが必要")
            expect(card).to_contain_text("承認済みの復旧手順")
        assert "tone-" + tone in card.get_attribute("class").split()
        actual, expected, border, bg = card.evaluate(STYLE)
        assert actual == expected and border == style, (stage, actual, expected, border)
        palette[stage] = [actual, bg]
        capture("noc", stage)
        if fact:
            for tab in ("loop", "integrated"):
                page.locator("#tab-" + tab).evaluate("b => b.click()")
                target = page.locator("#panel-" + tab)
                expect(target).to_contain_text("ゲートウェイ観測：" + fact)
                if stage != "ready":
                    expect(target).not_to_contain_text("ゲートウェイ観測：準備完了")
                capture(tab, stage)
            page.locator("#tab-noc").evaluate("b => b.click()")

    check("ready", "ok", "solid", "準備完了", "準備完了")
    page.clock.fast_forward(2100)
    check("expired", "unknown", "dashed", "有効期間が過ぎた", "利用不可")
    for sample, args in [
        (DENIED, ("denied", "warn", "double", "観測許可なし", "許可なし（原因未確定）")),
        (OTHER, ("uncommissioned", "warn", "double", "コミッショニングが必要")),
        (LOST, ("missing", "unknown", "dashed", "現在の状態を確認できない")),
    ]:
        with page.expect_response(ORIGIN + "/api/view"):
            page.clock.fast_forward(5000)
        expect(card).to_contain_text(args[3])
        check(*args)
    assert len({palette[key][0] for key in ("ready", "expired", "denied")}) == 3
    page.locator("#tab-integrated").evaluate("b => b.click()")
    for narrow in (320, 360, 390):
        page.set_viewport_size({"width": narrow, "height": 900})
        for view in ("field", "analyst"):
            page.locator("#view-" + view).evaluate("b => b.click()")
            for setting in (mode, "wall"):
                page.locator("#mode-" + setting).evaluate("b => b.click()")
                assert page.evaluate("document.documentElement.scrollWidth") <= narrow + 1, (
                    narrow, view, setting)
    assert FILES.keys() <= fetched
    assert not errors, errors
    print(width, mode, json.dumps(palette))
    context.close()
    return palette


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    folder = Path(sys.argv[1])
    folder.mkdir(mode=0o700)
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH")) as chromium:
            print(chromium.version)
            for width in (1440, 390):
                day, night = [exercise(chromium, folder, width, mode) for mode in ("day", "night")]
                assert day["ready"][1] != night["ready"][1]
