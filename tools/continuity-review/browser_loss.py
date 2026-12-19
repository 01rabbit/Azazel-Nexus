"""Exercise failed refresh, access refusal and expiry with offline fixtures."""
import os

from browser_review import CASES, FILES, OPS, ORIGIN, STATIC, expect, sync_playwright


def run(browser, width, mode):
    ctx = browser.new_context(viewport={"width": width, "height": 900},
                              service_workers="block", locale="ja-JP")
    errors = []
    stage = "initial"

    def mock(route):
        req = route.request
        path = req.url.removeprefix(ORIGIN)
        if req.method != "GET" or not req.url.startswith(ORIGIN + "/"):
            errors.append("unexpected request")
            return route.abort()
        if path in FILES:
            return route.fulfill(path=STATIC / FILES[path])
        if path == "/api/session":
            return route.fulfill(json={"authenticated": stage != 401, "csrf": "mock"})
        if path in OPS:
            return route.fulfill(status=403, json={})
        if path != "/api/view":
            errors.append("unexpected route")
            return route.abort()
        if stage == "offline":
            return route.abort()
        if stage == "invalid":
            return route.fulfill(json={"schema": "invalid"})
        if isinstance(stage, int):
            return route.fulfill(status=stage, json={})
        sample = CASES[0 if stage == "initial" else 2][0]
        return route.fulfill(json={
            "schema": "azazel-nexus/ui-model/1", "origin": {"kind": "fixture"},
            "summary": {}, "pending": {}, "authority": {}, "setup": {"steps": []},
            "sections": {"decoy_records": sample},
        })

    ctx.route("**/*", mock)
    page = ctx.new_page()
    page.on("pageerror", lambda _: errors.append("page error"))
    page.on("crash", lambda _: errors.append("renderer crash"))
    page.goto(ORIGIN + "/#integrated")
    page.locator("#view-analyst").evaluate("b => b.click()")
    page.locator("#mode-" + mode).evaluate("b => b.click()")
    card = page.locator('[data-continuity="management"]')
    conn = page.locator("#conn")

    def check(index):
        expect(card).to_be_visible(timeout=15000)
        expect(card.locator("dd").first).to_contain_text(CASES[index][1], timeout=15000)
        assert card.locator("dd").all_inner_texts()[1:] == ["未確認"] * 6
        assert "SENSITIVE_FIXTURE" not in page.locator("body").text_content()
        assert not errors

    check(0)
    for failure in ("offline", "invalid", 503, 403, 421, 401):
        stage = failure
        if failure in (401, 403, 421):
            expect(card).to_have_count(0, timeout=15000)
            expect(page.locator("#panels")).to_be_hidden()
            if failure == 401:
                expect(page.locator("#login")).to_be_visible()
                break
            expect(conn).to_contain_text("前回の内容は破棄しました")
        else:
            expect(conn).to_contain_text("保存された前回表示", timeout=15000)
            check(0)
        stage = "recovered"
        check(2)
        expect(conn).not_to_contain_text("更新停止")
        stage = "initial"
        check(0)
    assert not errors
    ctx.close()
    print(width, mode, "OK", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH")) as browser:
            for viewport in (390, 1440):
                for theme in ("day", "night"):
                    run(browser, viewport, theme)
