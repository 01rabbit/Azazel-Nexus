# Field operator tasks — draft for the owner's review

Status: **draft**, with the owner's answers of 2026-12-09 recorded below. Written on 2026-12-09 from the product's own next-step logic
(`ui_model._next`, the nine `NEXT_CODES`) and the screen evaluation of the Field
COP prototype ([field-cop.md](field-cop.md)). No operator has been observed or
interviewed yet. The open questions at the end are for the owner.

Why this comes first: the ASM Consortium lists "changing the color palette of
individual displays" as one of the most common failure modes of HMI upgrades,
and asks for an operator interaction requirements analysis before display
content is decided (white paper of 2015-03-31, *Operator Situation Awareness
and Delivering ASM compliant High Performance HMIs*). The prototype started
from palette and layout; this list is the missing step.

## Who

| Role | On site | Can do | Cannot do |
| --- | --- | --- | --- |
| Field operator (the reader of the field view) | yes, with the rugged tablet | read the console; tap; fetch an incident's handoff package; call or message someone; at times run the shown terminal commands, `sudo` included, because nobody else is there | decide or enforce anything (Edge does). They are not a specialist: they run a command because they have to, not because they know what it does |
| Remote expert (SOC / NOC analyst) | usually no | read a handoff package; advise | — |
| Administrator (installs and commissions Nexus) | sometimes | terminal, sudo, setup, install | — |

## Situations

- **Routine glance**: the operator looks at the tablet between other work. Most
  glances end with "nothing to do".
- **Something changed**: a state word or the headline changed since the last
  glance.
- **Handover**: a shift changes, or someone asks "how is it?".
- **Recovery**: the node itself is not reading, not set up or partly failed.

## Tasks

Each task names what starts it, what the operator needs to see, the decision,
what they do, and what must not happen. Times are provisional targets from
field-cop.md; none has been measured.

| ID | Task | Starts when | Needs to see | Decides | Does | Must not happen | Target |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T0 | Glance | routine | the headline; the four areas and their words; whether anything is unknown | anything to do? | nothing, or taps the area that needs attention | reading unknown as "fine" | 3 s |
| T1 | The console cannot read | `read_model_unavailable` | that the screen itself is blind, in plain words | who to tell | tells the administrator (the next command is a terminal command) | trusting the last picture | 5 s |
| T2 | The path is down or absent | `check_uplink` | which family (IPv4 / IPv6) has no path or a down link; that reachability is not measured either way | is it local (cable, Wi-Fi, power) or upstream? | checks what they can touch; calls the network side | concluding "the internet is up" from an observed path | 10 s to name the area |
| T3 | Incidents are open | `review_incidents_and_hand_off` | how many, the most severe, what Edge *would* do (not executed) | which incident to hand off first | opens SOC, selects it, fetches the handoff package, sends it to the expert | treating "Edge would block" as "blocked"; acting as the enforcer | 10 s to name the incident |
| T4 | A unit failed | `check_failed_units` | which unit, by name, and which function it serves (intake, explanation, audit…) | is the function the mission needs affected? | tells the administrator the unit name | restarting or changing anything from the console (it has no action) | 10 s to name the unit |
| T5 | Observers are off | `enable_observers` | that NOC and unit views are blind because their observers are not enabled | whose job is it? | passes the shown command to the administrator | reading empty views as "no problem" | 5 s |
| T6 | A source cannot be read | `check_unreadable_sources` | which source; that it is a permission problem, not a fault of the node | — | passes it to the administrator | — | — |
| T7 | A source is stale | `check_stale_sources` | which source and how old | is the writer stopped? | tells the administrator | trusting the stale value | — |
| T8 | Setup is not finished | `continue_setup` | how many steps remain and the next one | — | leaves it to the administrator (commissioning is not a field task) | the field view looking alarming every day for a known, planned state | — |
| T9 | Nothing to do | `keep_monitoring` | the same as T0, calm | — | nothing | — | — |
| T10 | Handover / "how is it?" | asked | headline, the four areas, what is not known | — | reads them out | omitting the unknowns | 10 s |
| T11 | Power and load | on battery, or the operator wonders | AC or battery, charge, pressure (no threshold, no remaining time) | connect AC? | connects power if they can | reading a charge as remaining time | — |

## What this asks of the field view

Derived from the tasks; each line names the tasks it serves.

1. One screen without scrolling holds the headline, the four areas, the first
   next step and what is not known (T0, T9, T10).
2. A failed unit and an incident are named on that screen, not only drawn on a
   map (T3, T4).
3. Each area's number carries the context that keeps it from being misread:
   stopped units are not a fault before activation; a path is not reachability;
   an empty view may mean an observer is off (T0, T2, T5).
4. The first next step says **who** does it. Most of them (T1, T4–T8) are the
   administrator's, with a terminal command the field operator only passes on.
5. A planned, unfinished setup (T8) must not look like an emergency every day.
6. The only things the field operator presses are: an area, an incident, and the
   handoff package. Those must be large in physical size (about 10 mm or more,
   more with gloves or in motion).
7. No machine codes and no product jargon ("would", "observe-only", unit file
   names without a plain name) in the field view.

## The owner's answers (2026-12-09)

| Question | Answer |
| --- | --- |
| Terminal and `sudo` | The field operator may also be the administrator, but is not a specialist with the right skills: a person who has to do it because nobody else can. |
| Where | gloves; outdoors and in bright light; on a desk indoors; an evacuation shelter in a disaster; a forward command post |
| How often | glances between other work |
| Unfinished setup on a deployed node | rare; showing it as a warning is right |

## What the answers change

1. **Commands become guided steps for a non-specialist.** A command is shown
   with what it does in plain words, whether it only reads or changes the node,
   what to expect after it, and what to do if the result differs. A command that
   changes the node (`sudo`) is marked as such before it is shown. One step at a
   time. The console still runs nothing. (T1, T4–T8)
2. **Gloves decide the target size.** About 10 mm is the bare-finger figure
   (Parhi et al. 2006, NN/g); the gloved figure is not established by any source
   this review could open, so it is measured on the pilot machine with gloves
   before the size is fixed.
3. **DAY and NIGHT are field requirements, not options.** Outdoors needs a
   legible screen in bright light; a forward command post and a shelter at night
   need low luminance. Both are tested on the pilot machine.
4. **Stress and unfamiliarity are the normal case**, not an exception: a shelter
   or a command post is run by people under load. The field view's sentences are
   short, plain and tell the reader who acts.
5. **The glance is the main use.** The one-screen rule (item 1 above) is the
   first requirement.
6. **Unfinished setup stays a warning** (T8); no special calm state is needed.

## Open questions still open

- Who is the remote expert, and how does a handoff package reach them
  (network, USB, a messenger)?
