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

## Optional real-clock coverage

In the same isolated environment run `python3 -B tools/continuity-review/browser_stability.py 35`
for a short smoke check or pass a duration up to 28800 seconds for a bounded
run. The page uses its own polling timer. Verify one card, historical updates,
six unknown live fields, no sensitive canary text, and card width on every poll.
The modes and viewport alternate. Timings are measured by monotonic time.
One compact JSON progress row is printed every 15 minutes and on exit. No image
or log file is created by this script. Browser heap values are diagnostic only.
A missed poll needs investigation and cannot be counted as a successful run.
These are synthetic browser results. Never credit time here to R5.

## Interrupted refresh and session loss

In the same isolated environment run `python tools/continuity-review/browser_loss.py`.
Exercise aborted requests, invalid models, 503, 403, 421 and expired sessions.
Check for an explicit saved-view warning during outages, removal of the card
on refusal and fresh counts on recovery. No real sign-in or network is needed.
