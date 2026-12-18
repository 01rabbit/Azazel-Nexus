"""Bounded real-clock UI stability exercise, mocks only. This is not R5."""
import json
import os
import sys
import time

from browser_review import CASES, FILES, OPS, ORIGIN, STATIC, expect, sync_playwright


# Separate unknown readings with distinct observed totals. The final value
# must also differ from the first so a missed update cannot pass at wraparound.
CYCLE = (CASES[0], CASES[1], CASES[2], CASES[3],
         (dict(CASES[0][0], contacts=4), "接触 4 件"), CASES[4],
         (dict(CASES[0][0], contacts=5), "接触 5 件"), CASES[5])


def exercise(browser, seconds):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900},
                              service_workers="block", locale="ja-JP")
    page = ctx.new_page()
    page.set_default_timeout(15000)
    faults = []
    count = 0

    def route_request(route):
        nonlocal count
        req = route.request
        path = req.url.removeprefix(ORIGIN)
        if req.method != "GET" or not req.url.startswith(ORIGIN + "/"):
            faults.append("unexpected request")
            return route.abort()
        if path in FILES:
            return route.fulfill(path=STATIC / FILES[path])
        if path == "/api/session":
            return route.fulfill(json={"authenticated": True, "csrf": "mock"})
        if path in OPS:
            return route.fulfill(status=403, json={})
        if path == "/api/view":
            sample, _ = CYCLE[count % len(CYCLE)]
            count += 1
            return route.fulfill(json={
                "schema": "azazel-nexus/ui-model/1", "origin": {"kind": "fixture"},
                "summary": {}, "pending": {}, "authority": {}, "setup": {"steps": []},
                "sections": {"decoy_records": sample},
            })
        faults.append("unexpected route")
        return route.abort()

    ctx.route("**/*", route_request)
    page.on("pageerror", lambda _: faults.append("page error"))
    page.on("crash", lambda _: faults.append("renderer crash"))
    page.goto(ORIGIN + "/#integrated")
    page.locator("#view-analyst").evaluate("b => b.click()")
    card = page.locator('[data-continuity="management"]')
    expect(card).to_be_visible()
    start = time.monotonic()
    report_at = 0
    checks = 0
    gap = 0.0
    prior = start
    # One browser-side snapshot per poll. Return predicates only, never page text.
    snapshot = """expected => {
      const cards = document.querySelectorAll('[data-continuity="management"]');
      if (cards.length !== 1) return false;
      const c = cards[0];
      const rows = Array.from(c.querySelectorAll('dd'), d => d.innerText);
      return rows.length === 7 && rows[0].includes(expected)
        && rows.slice(1).every(t => t === '未確認')
        && c.clientWidth > 0 && c.scrollWidth <= c.clientWidth + 1
        && !document.body.textContent.includes('SENSITIVE_FIXTURE');
    }"""
    while True:
        n = count
        assert n == checks + 1, ("unexpected poll count", n, checks)
        _, expected = CYCLE[(n - 1) % len(CYCLE)]
        # The route is fulfilled before the renderer applies the new model.
        deadline = time.monotonic() + 3.5
        while not page.evaluate("""expected => document.querySelector(
                '[data-continuity="management"] dd')?.innerText.includes(expected)""", expected):
            assert time.monotonic() < deadline, "historical count did not refresh"
            page.wait_for_timeout(40)
        if n % 30 == 1:
            mode = ("day", "night")[(n // 30) % 2]
            page.locator("#mode-" + mode).evaluate("b => b.click()")
            width = (1440, 390)[(n // 60) % 2]
            page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate(snapshot, expected), ("card integrity", n)
        assert not faults, faults[:2]
        instant = time.monotonic()
        gap = max(gap, instant - prior)
        prior = instant
        checks += 1
        elapsed = instant - start
        if elapsed >= report_at or elapsed >= seconds:
            metrics = page.evaluate("""() => ({
              nodes: document.querySelectorAll('*').length,
              heap: performance.memory ? performance.memory.usedJSHeapSize : null
            })""")
            print(json.dumps(dict(metrics, elapsed=int(elapsed), polls=checks,
                                  max_gap=round(gap, 2), width=width, mode=mode)), flush=True)
            report_at += 900
        if elapsed >= seconds:
            break
        with page.expect_response(ORIGIN + "/api/view", timeout=15000):
            page.wait_for_timeout(1)
    ctx.close()


if __name__ == "__main__":
    duration = int(sys.argv[1]) if len(sys.argv) == 2 else 35
    if not __debug__ or not 35 <= duration <= 28800:
        raise RuntimeError("use assertions and 35..28800 seconds")
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH")) as chromium:
            exercise(chromium, duration)
