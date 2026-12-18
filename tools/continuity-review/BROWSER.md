# Management continuity dashboard review

Only use a disposable network-disabled environment. Provide Japanese fonts,
Python 3.11+, Playwright Python with clock support, Chromium and a fresh directory.

    python3 -B tools/continuity-review/browser_review.py /tmp/continuity-images

The browser loads the dashboard from this checkout through a reserved mock origin.
All requests are intercepted. CHROMIUM_PATH may select a local browser.
Check 28 full-page screenshots across DAY/NIGHT and wide/narrow sizes. Cases
include multiple attempts per contact, stale data, zero, impossible counts,
wrong type, absence and recovery of historical data. The six live fields must
remain unverified. No control is provided. The separate gateway review branch
contains the responsive layout fixes. This test targets card overflow only.
