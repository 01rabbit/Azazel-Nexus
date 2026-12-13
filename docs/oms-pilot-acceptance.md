# OMS-021/022 pilot evidence worksheet (unmeasured)

The owner-ratified pilot machine in the [deployment candidate table](deployment-candidates.md), actual HG-05 reserve, the First Light gates and explicit physical admission precede pilot operation. Record reviewer, UTC range, component SHAs, signed policy/fixture hashes, resource accounting and redacted evidence locations. Never record permanent device identifiers. This worksheet is for the admitted test operator.

| Trial | Required observation |
|---|---|
| 10,000 approved synthetic cards with Japanese terms | Record query mix and raw latencies, p95 <=200 ms, independent citation checks, gaps and truncation |
| Stop, freeze and restart the optional OMS path | Record Core and Edge continuity, deadlines and audit outcome |
| Quota/inode exhaustion, withheld Core reserve | Optional work sheds before Core, widening refused, emergency revocation preserved |
| Revoke during export; replay a restored disk | No stale release; latest independent checkpoint retained outside restore domain |
| Power interruption before and after commit acknowledgment | Reboot and verify exact admissible generation and all committed bytes; no partial promotion |
| 24 h and 72 h endurance | Record resource high-water marks, stop counts, unapproved outputs and service health |

For the Japanese search trial, preselect probes with a single expected citation or an expected empty answer. Independently record the expected digest before the query. Record one row per probe with columns `sample,latency_ms,expected_digest,returned_digest,coverage,truncated`. Use an empty digest for absence, coverage `complete`/`partial`/`unknown`, and truncation `yes`/`no`. Run `python tools/oms_hil_search.py measurements.csv` for nearest-rank p95 and counts of missing or unexpected citations, coverage gaps and truncations. Preserve the input timings and the corpus count alongside the output. This report covers the search trial only.

Pre-register at least 12 matched blocks (pilot, not powered for efficacy), equal allocation across ABCD/BCDA/CDAB/DABC orders, random assignment within order, and four comparable held-out cases per block. A=no memory, B=log search, C=verified local memory, D=approved transferred memory. Fix policy, hardware, workload and adjudication rubric in advance. Keep operators blind to scenario answers. Independent reviewer scores evidence traceability, correct judgment, counterevidence handling and scope (one point each). Include all failures and incomplete blocks; report incomplete cohorts separately and do not impute values.

Record block,arm,investigation_s,edge_p95_ms,quality in CSV and run `python tools/oms_pilot_evaluation.py observations.csv`. Report all blocks and median paired changes against A, plus per-block range; retain raw timing series. Targets: investigation time reduction >=30%, Edge p95 increase <=5%, no drop in judgment score, zero observed unauthorized results/stops, all citations traceable or disclosed as missing. These are acceptance targets, not a claim about operational effectiveness. Evidence and independent review required before marking either work item complete.

Before collecting observations, freeze a CSV roster with columns `block,order`. For the registered cohort add a `status` column to the observations CSV. Use `completed` for a scored observation and `failed` for a failed attempt. Run `python tools/oms_pilot_evaluation.py observations.csv --roster roster.csv` to report the registered denominator, failed and missing arms (including entirely unstarted blocks), and paired effects for complete blocks. Retain failure evidence with the trial record.

Prepare a private CSV with columns `block,case_id` containing four comparable held-out case IDs per registered block. The reviewer checks prior exposure and case equivalence. Before conducting trials, choose a seed and run `python tools/oms_pilot_evaluation.py cases.csv --roster roster.csv --allocate-cases 598 > assigned.csv` (replace 598 with the chosen seed). Freeze the resulting roster, which retains the arm order and maps each arm to one case. Include `case_id` on each observation, including failed attempts, and pass `--roster assigned.csv` during analysis to check case identity. Keep the answer key separate from the operator schedule.

The owner fixed the evaluation for the OMS-022 trial before it ran ([#598](https://github.com/01rabbit/Azazel-Nexus/issues/598), 2026-12-13, second case version). The primary measure is investigation time: the median, over complete blocks, of the within-block time reduction against A. Judgment quality is a check that quality held, not a second primary measure. Report its change against A on the same complete blocks, and state both effects when time falls and quality drops together. Pass the private answer key with `--key review-key.csv` (columns `case_id,判断`, values `可`/`不可`) together with the case-assigned roster. `arm_table` then has one row per arm with these fields:

- `key_yes`, `key_no`: how many of the arm's registered cases have `可` or `不可` as the correct answer. The denominator is every registered case of that arm.
- `full_score`, `scored`: observations that scored 4, out of completed observations.
- `full_score_rate`, `full_score_pct`: the full score rate as a fraction and a percentage. Both are null when nothing was scored.
- `failed`, `not_started`: failed and missing arms.

Publish only these per-arm counts. Case-level answers and the key stay on the restricted path. The interpretation must mention the uneven answer composition across arms and the ceiling: where the full score rate is high, a quality difference is hard to detect.

The arm table also gives median investigation seconds and median quality over the scored observations in that arm, including observations from incomplete blocks. With no scored observations both medians are null. Use the matched effects under `complete_case_summary` for the primary time comparison and the paired quality check against A.

第3版の採点鍵を `--key` に指定すると、補助集計 `correction_table` を出力する。
全条件をまとめ、鍵の「訂正取消件数」が 0 の群（absent）と 1 以上の群（present）について、
登録件数、採点済み件数、調査時間（秒）の中央値、判断品質（点）の中央値を示す。
中央値には未完了ブロックの完了観測も含め、完了観測がない群は null とする。
主指標は従来どおり完了ブロック内の対 A 比較とする。
