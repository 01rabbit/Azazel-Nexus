# Field COP — touch and display measurement on the pilot machine

Measured on 2026-12-09 (09:42 UTC) on the owner-ratified pilot machine, by the
owner, with a local test page that sends nothing
(`touch-test.html`, kept with the pilot's staging files; not part of the
product). One person, eight taps per size and hand condition, keyboard dock
attached. This is a single check, not a study: it gives sizes to design to, not
error rates.

## Display, as the browser reports it

| Item | Value |
| --- | --- |
| Panel | 1920 × 1200 device px, about 217.6 × 136 mm (8.8 device px per mm) |
| Browser | Firefox ESR 153 on GNOME (Wayland) |
| `devicePixelRatio` | 1.76, so 1 mm ≈ 5 CSS px |
| Viewport | 1087 × 563 CSS px |
| `(pointer: coarse)` / `(any-pointer: coarse)` | false / false |
| `navigator.maxTouchPoints` | 5 |
| 56 / 48 CSS px | 11.2 / 9.6 mm |

Consequence: the prototype's touch layout, keyed to `(pointer: coarse)`, never
applied on the pilot. The touch screen is recognised by its touch points as
well since this measurement.

## Taps

| Size | Bare: hits | Bare: largest offset from centre | Gloved: hits | Gloved: largest offset from centre |
| --- | --- | --- | --- | --- |
| 6 mm | 7/8 | 3.1 mm | 3/8 | 5.7 mm |
| 8 mm | 8/8 | 2.2 mm | 7/8 | 5.5 mm |
| 10 mm | 8/8 | 2.3 mm | 7/8 | 5.2 mm |
| 12 mm | 8/8 | 3.0 mm | 8/8 | 6.4 mm |
| 15 mm | 8/8 | 3.8 mm | 7/8 | 8.3 mm |
| 20 mm | 8/8 | 3.6 mm | 8/8 | 8.8 mm |

All taps were reported as `touch`. The owner reported no discomfort with
gloves during the test, while 9 of 48 gloved taps missed: a miss is not
necessarily felt.

The owner also reported that the prototype's screen read well (DAY outdoors,
NIGHT in the dark, as far as tried).

## Sizes chosen from it

| Target | Physical | CSS px on the pilot |
| --- | --- | --- |
| Primary: area tiles, the next step's button, the five screens | 20 mm | 100 |
| Other controls | 12 mm, 3 mm apart | 60, 15 apart |
| Body text | 3.2 mm | 16 (nothing under 14) |

The gloved offsets (up to 8.8 mm) set the primary size; 12 mm hit 8/8 with
gloves but 15 mm missed once, so eight taps cannot show that 12 mm is enough
for a primary action.

## Layout on a 563 px high screen

The field view's first screen on the pilot holds, without scrolling: the
headline with the count of unknowns, the next step with its 100 px button, and
the four area tiles (checked in a 1087 × 563 frame on the demo, pilot-like and
fault read models). What it touches, what is not known and the service map
follow below. The five screens are a left rail of 100 px rows: a bottom bar of
that height would leave too little of 563 px.
