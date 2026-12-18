# Offline whole-page review

Only in a disposable Linux container with outbound networking disabled, Japanese fonts,
Python 3.11+, Playwright Python >=1.45 and its Chromium installed. No live server,
accounts or device data. Run from the repository root with a fresh output directory.

    python3 -B tools/gateway-health-review/browser_review.py /tmp/gateway-images

CHROMIUM_PATH can select an existing Chromium executable. The test routes a reserved
invalid origin to the checkout's unmodified UI files and synthetic JSON, denies ops
reads and aborts unexpected requests. No API writes. A controlled clock drives expiry
before the next poll. Check the 44 full-page PNGs locally for clipped labels, overlap,
legibility and consistency. The printed RGB values and border checks test semantic
colors, not WCAG compliance. Programmatic clicks test rendering, not physical touch.
This does not test authentication, the collector, or production safety gates.
