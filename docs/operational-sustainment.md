# Cyber Operational Sustainment — research and design proposal

Status: **target contract / design-only proposal**. No runtime authorization, release claim or hardware evidence. First Light (#478), the #83 series audit gate, #511 gateway prerequisite, #513 First Defense and ADR-0015 remain in force. Any later implementation requires the applicable accepted ADR, owning contract and owner approval. This proposal does not restore removed code or add a second decision authority.

## Definition and scope

Cyber operational sustainment is the ability to maintain trustworthy essential mission functions over a required interval despite cyber threats, disruption and finite support resources, while preserving safe recovery options. Nexus is a field-deployable integrated SOC/NOC system for this outcome, not a guarantee of mission success and not a replacement for organizational continuity planning. Preserve capability, extend endurance, sustain the mission.

Temporal Advantage is a mechanism (suppress harmful progress, accelerate correct response, preserve legitimate service); mission sustainment is the outcome. A faster response is not valuable if it destroys the essential service or violates the trust boundary. Continuation is subordinate to safety, integrity, legal authorization and the ability to recover.

Distinguish the protected mission's essential services from the defensive appliance's own essential functions. A running Nexus does not prove a functioning mission. A disconnected or absent Edge does not confer enforcement authority on Nexus.

## Research lineage and implications

| Source | Established idea | Proposed Nexus translation |
| --- | --- | --- |
| [US Army, Operations Change the Army's Approach to Sustainment (2025)](https://www.army.mil/article/282480/operations_change_the_armys_approach_to_sustainment) | freedom of action, operational reach, endurance | measure remaining support horizon and preserve options; civilian applications need no military command model |
| [US Army, The right questions for sustainers (2018)](https://www.army.mil/article/203908/the_right_questions_for_sustainers_to_ask_and_answer_on_the_battlefield) | sustainment estimates and reporting | resource trend and constraint reporting, not automatic command |
| [CMU SEI, Survivable Network Systems (1997)](https://www.sei.cmu.edu/library/survivable-network-systems-an-emerging-discipline/) and [SNA method (2000)](https://www.sei.cmu.edu/library/survivable-network-analysis-method/) | preserve mission-essential services despite intrusion; resistance, recognition, recovery | essential service scenarios and independent outcome probes |
| [MITRE, Evaluating the Impact of Cyber Attacks on Missions (2010)](https://www.mitre.org/news-insights/publication/evaluating-impact-cyber-attacks-missions-0) | mission impact assessment | operator-defined dependency mapping; compare defensive side effects |
| [NIST SP 800-160 v2 r1 (2021)](https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final) | anticipate, withstand, recover, adapt | map design decisions to existing resilience engineering, do not claim novelty of resilience |
| [MITRE, Cyber Resiliency Engineering Framework](https://www.mitre.org/news-insights/publication/cyber-resiliency-engineering-framework) and [SCRAM](https://www.mitre.org/news-insights/publication/structured-cyber-resiliency-analysis-methodology) | structured analysis and tradeoffs | compare alternatives under declared assumptions |
| [MITRE, Metrics and Scoring in Practice](https://www.mitre.org/news-insights/publication/cyber-resiliency-metrics-and-scoring-practice-use-case-methodology) | scenario-specific measures of effectiveness | publish raw outcomes and scenario context before any aggregate score |
| [NIST IR 8286D upd1](https://csrc.nist.gov/pubs/ir/8286/d/upd1/final) and [SP 800-34 r1](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final) | business impact and contingency planning | predeclare essential services, outage limits and recovery objectives |
| [Resilience Engineering Association, Hollnagel](https://www.resilience-engineering-association.org/what-is-resilience-engineering/) and [four potentials](https://www.resilience-engineering-association.org/resources/where-do-i-start/) | performance under variable conditions; anticipation, monitoring, response, learning | feedback from observations and after-action review; human judgment remains necessary |
| [Google Cloud, graceful degradation](https://docs.cloud.google.com/architecture/framework/reliability/graceful-degradation) | bounded overload handling and reduced service | protect core reserve, limit optional work, measure cascading effects |

This is a selective first-pass lineage, not a systematic novelty review. The research hypothesis is that combining these ideas in a low-resource, disconnected, auditable field appliance can improve mission outcomes relative to credible alternatives. No claim of priority or demonstrated benefit is made.

## Operational model

An operator declares the mission interval, essential services, minimum acceptable throughput/latency/integrity, maximum interruption, dependencies, authority, recovery deadline and resource reserve. Use the existing [capability model](capability-model.md) and [degradation matrix](degradation-matrix.md); do not invent parallel capability levels. Mission constraints never grant capability or authority. Any cross-product canonical record belongs to Fabric.

Observe resource trends (power, usable RAM, CPU, thermal limits, storage, link availability, operator interventions), service outcomes and evidence freshness separately. Report unknown, stale and unobservable dimensions explicitly. An estimated time to a reserve threshold is conditional on workload assumptions; do not convert unavailable measurements into zero or false precision. A resource estimate is not a mission forecast unless dependency and service evidence support it.

Recommend bounded, reversible reductions of optional work before exhaustion. Recommendations are advisory; existing approved lifecycle and Edge policy boundaries remain unchanged. Preserve evidence and audit integrity; never silently disable trust checks or add control rights. If essential safety constraints cannot be met, report the failure and follow approved withdrawal/recovery procedure. Reconstitution requires verified artifacts, fresh identity/commissioning, explicit admission, replay protection, and selective state transfer. Do not assume Boot integration or state portability is implemented.

## Evaluation design

For each essential service j, define a pass predicate P_j(t) from independently observed quality, integrity and freshness against a predeclared requirement. Missing evidence is unknown, not pass. Report verified compliant duration, violated duration, unknown duration, longest interruption and useful completed work separately. A strict mission pass requires all essential predicates and safety constraints; an average must not hide failure of an indispensable service. The first sustained violation (with an agreed tolerance window) bounds observed endurance; trials ending before a violation are right-censored, not infinite endurance.

Report energy (Wh), peak memory, CPU/thermal throttling, packet loss and latency, audit completeness, time to correct operator decision, hands-on minutes, time to trusted recovery, and harmful side effects. Where useful report verified mission-service time per Wh, but never reward unsafe operation. Report paired differences, distributions, uncertainty and missing data. Pre-register thresholds and repeat count before testing; inherited service objectives remain unchanged.

Compare (A) a credible conventional gateway with native resource controls and equivalent policy, (B) the same Azazel components without sustainment-specific advisory functions, and (C) the proposed configuration. Match hardware, workloads, topology, policy, starting battery condition, ambient temperature and fault schedules. Randomize or counterbalance trial order; preserve independent service probes and logs outside the DUT where feasible. No artificial disabling of baseline resilience features. Include no-fault overhead, external link loss, benign load saturation, battery reserve, stale knowledge, storage pressure, path loss and approved recovery in an isolated lab. Add compound faults only after single-fault baselines. No live production tests without authorization.

Falsification: no improvement in essential service outcomes under equal constraints, unsafe actions, unacceptable overhead, concealed unknowns, broken audit or degraded recovery refute or limit the hypothesis. A green CI result is not effectiveness evidence.

## Staged work and exit criteria

1. First Light: unchanged I0–I3 and existing hardware gates; record only authorized observations.
2. First Defense: existing #513 and Edge-owned policy enforcement gate; do not change authority.
3. Post-First-Light linked loop: ADR-0015 / #190; separately approved designs for optional components.
4. Sustainment design: after owning decisions, define mission requirements and external probe plan, then a read-only resource and mission status projection with bounded overhead. No runtime changes are authorized by this document.
5. Comparative validation: pre-register scenario, comparator, stop rules, metrics and evidence format; publish negative results and separate software, VM and physical evidence.
6. Consider adaptive optional workload control and trusted state handoff only after evidence supports the need and the owning ADRs authorize them.

For every proposed feature ask: which essential mission outcome improves, what scarce resource does it consume, what evidence would falsify the benefit, what safety constraints apply, and is a simpler existing mechanism sufficient?

## Open questions

- Which mission service is the initial reference workload? Gateway transit is a candidate, not a complete mission definition.
- Can the 8 GiB pilot measure meaningful resource headroom without compromising I0–I3?
- What independent probes and time synchronization are feasible offline?
- How should safe withdrawal be represented without implying Nexus enforcement authority?
- Which mission dependency and portability contracts belong in the series roadmap and Fabric?
- Which comparable existing field appliances and research prototypes should enter a systematic prior-art review?

These questions are design backlog, not new First Light acceptance criteria.


## Second-pass research: interdisciplinary transfer (2026-12-07)

These sources were checked at the source-page/abstract level. Transfer is a design hypothesis, not a claim that Nexus meets aerospace, real-time or firmware standards.

| Research source | Transfer hypothesis | Existing work / evidence owner |
| --- | --- | --- |
| [NASA fault detection and response](https://swehb.nasa.gov/spaces/SWEHBVD/pages/102695798/9.07%2BFault%2BDetection%2Band%2BResponse) | Safing must preserve recovery and secondary fault awareness; unsafe continuation is not success. | #522, #4 |
| [Mixed-criticality systems survey](https://pure.york.ac.uk/portal/en/publications/a-survey-of-research-into-mixed-criticality-systems/) | Preserve essential workloads under contention before optional work; no hard real-time guarantee on the pilot. | #115 |
| [Google SRE: cascading failures](https://sre.google/sre-book/addressing-cascading-failures/) and [handling overload](https://sre.google/sre-book/handling-overload/) | Measure retry amplification, queue age and compound failures; compare existing native controls before adding mechanisms. | #4, #115 |
| [Linux PSI](https://cdn.kernel.org/doc/html/latest/accounting/psi.html), [systemd pressure](https://systemd.io/PRESSURE/) | Read-only contention telemetry can distinguish utilization from actual stalled work; measure collection overhead. | #115 |
| [Resilience Analysis Grid](https://resilienceengineeringinstitute.org/resilience-analysis-grid/) | Anticipate, monitor, respond and learn with evidence, freshness and human review; no automated policy learning. | #190 |
| [NASA TLX](https://www.nasa.gov/human-systems-integration-division/nasa-task-load-index-tlx/?trk=article-ssr-frontend-pulse_little-text-block) | Subjective operator workload complements accuracy, intervention time and unsafe choices; not a proxy for mission success. | #93 |
| [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final), [SP 800-184](https://www.nist.gov/publications/guide-cybersecurity-event-recovery) | Protect/detect/recover and tested recovery playbooks inform trustworthy reconstitution; no platform compliance claim. | #522 |

### Design implications

Separate resource reserve, mission-service health and evidence confidence. A degraded node may be healthy within its constraints while a dependent mission service is failing; never conflate them. Preserve the ability to withdraw safely and to re-establish trust on a replacement platform. Evaluate a subsequent fault during an already degraded state. Report defense-induced resource consumption as a cost, including optional analysis, queueing, retries, storage and operator attention. This is a proposed analytic category, not a novel established phenomenon.

Use Azazel#67 and Nexus#4 as the comparison contract: A/B/C above are conceptual contrasts only, not new arm IDs. Map them to the existing C0–C5 design where valid; any additional arm needs approval in the parent contract. Do not duplicate acceptance criteria or alter inherited service objectives. #115, #93 and #190 contain the specific research follow-ups; #522 is the separate design-only recovery gap. First Light remains unchanged.

## Evidence register

Use [the evidence register](operational-sustainment-evidence.md) for stable source IDs, checked source locators, supported propositions, design inferences, issue ownership and verification gaps. Literature evidence is not product validation. Earlier sources not yet enumerated in the register are provisional.


## Owner decision — minimalism-first sustainment (2026-12-07)

The owner adopts the Cyber Operational Sustainment System direction and requests a redesign or replacement of the demo-oriented UI (#523). This decision sets product direction; the existing approval and implementation gates remain in force.

Principles: Mission First, Minimalism, Resource Economy, Local Autonomy, Controlled Degradation, Trusted Recovery. Trust, safety, auditable decisions and the sole Edge authority remain non-negotiable.

Use three maturity objectives, not new capability states or authority levels:
- Passive sustainment: demonstrate mission-service continuity with existing offline, deterministic, bounded and auditable components.
- Assisted sustainment: expose verified constraints, available capabilities, uncertainty and recovery guidance using existing read models first.
- Adaptive sustainment: consider additional optional-workload control or trusted reconstitution only after comparative evidence demonstrates a gap and owning ADRs approve it.

Keep #478 First Light and #513 First Defense unchanged. The Alpha objective is a measurable continuity benefit from existing available components, not an additional release gate or a requirement to complete all optional features. #190 remains the approved post-First-Light integrated target with its existing prerequisites. Assisted/adaptive maturity may be pursued incrementally after the relevant gates; do not equate maturity with CORE/LITE/FULL.

Do not add a sustainment daemon, mission DB, AI resource controller, custom aggregate index, automatic migration, new frontend framework or parallel telemetry system by default. Reuse existing Linux, status and recovery mechanisms. For every proposal identify mission benefit, evidence, alternative, lifecycle cost, resource budget, and a condition for rejection. Research may substantiate an existing decision without creating implementation work.

### Operator console

#523 owns the presentation redesign. The target is an Operational Sustainment Console, not a SOC demonstration dashboard. Reuse the existing authenticated, read-only data path and CLI; choose presentation reuse or replacement based on actual code audit, touch-oriented operator tasks and measured overhead. Never show a fabricated endurance estimate, mission percentage, executed action or historical trend. Keep unknown, stale, would-action and verified effect distinct. Prototype with labelled fixtures in isolation; no changes to the pinned First Light candidate or admission of new runtime through this decision. Record the design and approval before production adoption.

## Owner clarification — integrated SOC/NOC foundation (2026-12-07)

SOC and NOC are coequal foundational product functions; operational sustainment is their shared purpose, not a replacement for either. SOC provides security observations, incident evidence, advisory analysis and Edge-owned authorized response; NOC provides commissioned network observations, connectivity and service-health evidence, fault diagnosis and recovery support. The integration correlates observations, distinguishes security risk from service degradation and identifies mission impact and tradeoffs without collapsing them into an unverified score. A healthy link is not proof of healthy service; a detection is not proof of enforcement; missing evidence stays unknown. Scope and current implementation status remain governed by existing capability and hardware gates; no claim of full enterprise SOC/NOC or new active NOC control.

#523 must provide coequal, directly accessible SOC and NOC views, with an integrated mission overview, sustainment/resource constraints and recovery/handoff. Keep security evidence and network evidence independently inspectable. Example operator tasks: distinguish overload from suspected attack without inferring causality; inspect legitimate-service impact of a proposed or verified Edge action; diagnose loss of a commissioned path; distinguish unknown service health from confirmed connectivity; identify safe recovery guidance. M.I.O. remains advisory and Edge retains sole defensive decision/enforcement authority. Reuse existing read models and NOC observations first; identify genuine missing telemetry rather than adding speculative data paths. No new First Light gate, runtime authority or restoration of retired features.
