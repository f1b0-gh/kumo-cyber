# Grade native Scenar workflows

The grader joins enrolled case members to executed workflows in a synthetic Scenar dataset. Each member is a native occurrence identified by its source-relative filename and record ID. Keep the capture, authorization policy, observer stream, enrollment and grading outputs private. Freeze the enrolled members and review schedules before opening grades. Only the resulting case outcomes and workflow registry are needed by the tenant review evaluator.

## Try an invented capture

From the repository root, use the checked-in audited fixture with Python 3.12 and Pydantic 2. The new output directory must have an owned parent that other users cannot write.

```bash
umask 077
grade_run=$(mktemp -d)
uv run --locked python scripts/scenar_grading.py tests/test_scenar_export.json "$grade_run/private"
```

The fixture has six cases. Two resolve to benign, one contains a confirmed effect plus an unresolved member, one contains only a blocked attempt, and two lack a verified terminal effect. The grader creates a mode-0700 directory and two mode-0600 files. It rejects existing destinations.

## Observe a simulation

Use the Scenar revision that produced the dataset and its pinned EvidenceForge backend. Scenar owns planning, generation, audit and bundle qualification. Its public main revision `00e84d0` accepts untagged bundle manifests. Tagged manifests with the later `maturity` field require their producing Scenar revision. The observer uses the EvidenceForge 2.1.2 baseline role selector, activity generator and Sysmon emitter interfaces. The held-fixed replay used backend behavior revision 162. Install each tool's locked dependencies in its own environment. [Scenar](https://github.com/f1b0-gh/scenar) · [EvidenceForge](https://github.com/Cisco-Talos/EvidenceForge)

Before generation, write a private grant policy. Each entry authorizes the exact selected source role, target role and one of the listed rights masks. Use the roles and grants approved for your simulation. The invented fixture uses this policy.

```json
{"grants":[{"source_role":"reader","target_role":"catalog","rights":["0x10"]}]}
```

Prepare a fresh dataset using the producer's `scenar dataset prepare` command. Then execute the wrapper using that producer's Python environment. Supply absolute paths for the prepared dataset, backend checkout, policy file and a new private directory outside the dataset.

```bash
umask 077
uv run --locked --project "$SCENAR" python scripts/scenar_capture.py \
  "$DATASET" "$BACKEND" "$POLICY" "$SIDECARS"
```

The wrapper intercepts each native generation stage. EvidenceForge selects the role pair and rights, dispatches process access, and emits its normal events. The observer records the selected grant decision, process and thread IDs, pre-render clock and actual dispatch result. Every in-scope launch can enter the registry, including launches with no detector match. Scenar runs its usual validation and qualification stages. The wrapper writes `capture-receipt.json` alongside the per-case sidecars. It gives the sealed dataset manifest digest, the policy digest, and the filename and SHA-256 of each observed stream. Inspect Scenar's qualification report before grading. If capturing a standalone EvidenceForge generation, run the same observer directly in the backend environment.

```bash
uv run --locked --project "$BACKEND" python scripts/scenar_observer.py \
  "$POLICY" "$SIDECARS/attempts.ndjson" generate "$SCENARIO" --output "$NATIVE" --seed "$SEED"
```

Standalone generation supplies the sidecar. Native grading also needs the corresponding Scenar dataset and audit.

## Grade a captured dataset

Write one private JSON export with `format` set to `scenar-grading/1`, the frozen `policy` object and a `captures` array. Each native capture entry has the following fields.

| Field | Source |
| --- | --- |
| `kind` | The literal `native`. |
| `dataset`, `manifest_sha256` | Dataset directory and frozen SHA-256 of its `manifest.json`. |
| `case_id` | Scenar plan case ID for this native generation. |
| `observer` | Object with `path` and `sha256` from the operator's receipt. Use `null` for a capture without an observer. |
| `tenant`, `population` | Frozen review enrollment. Population is `primary` or `challenge`. |
| `cases` | Object mapping each opaque enrolled review case ID to its nonempty list of native occurrence IDs. An empty object retains the workflows of a capture with no enrolled cases. |

Paths resolve relative to the export file, or can be absolute. Rebase the sidecar receipt's relative filename to that location. Copy the private policy whose original bytes match the receipt's `policy_sha256`. Build membership from the detector's original occurrence mapping. For example, a synthetic Windows member could be `data/node/windows_event_sysmon.xml#17`. Use the reader's exact native ID, including the Zeek transaction suffix for DNS. Record the export's digest when freezing enrollment.

```bash
uv run --locked --project "$SCENAR" python scripts/scenar_grading.py \
  "$EXPORT" "$OUTPUT" --export-sha256 "$EXPORT_SHA256"
```

Native mode verifies the bundle manifest, frozen dataset plan, qualified attempt, audit, intent overlay's native truth digest, source file hashes and sidecar pin. The `audited` input mode in the fixture accepts a trusted private export of those parsed records and audit results. It runs the same occurrence joins and requires no Scenar installation. Its source hashes and normalized records must come from the verified capture. The fixture shows the full structure, with invented identities and illustrative digests. Never derive an audited input from prior grades or model scores.

## Interpret a grade

For authored workflows, the grader maps the rendered execution ID through the private intent overlay to the authored event. Each terminal expectation needs one observed audit effect, one executed and emitted event, and one occurrence with the audited filename, record ID, file digest, source type and timestamp. Process-access, remote-command and task/service effects require their corresponding terminal audit relationships. The archive recipe includes its process-linked file creation. Scheduled routine steps use their individual audited effects. Mixed intent, an ambiguous ledger binding or incomplete terminal evidence leaves the workflow unresolved. A declaration without a launch supplies no workflow.

For a recurring connection, each executed action must account for the observed contact count. A positive transport effect requires an executed allow decision and `SF` records with positive response bytes. A policy block requires an executed deny decision and only `REJ` or `S0` records with zero or missing response bytes. The private authorization distinguishes otherwise similar successful workflows. These endpoints measure responsive transport or granted process access.

For baseline process access, the selected roles and rights must match the frozen grant policy. The join uses the dispatched host, source PID, target PID, source thread and rights, with an inclusive 100 ms tolerance between the pre-render and finalized Sysmon clocks. It requires exactly one candidate on both sides across the capture. Missing grants and ambiguous or missing records stay unresolved. Competing workflow claims to a terminal occurrence invalidate those workflows.

| Private output | Fields and interpretation |
| --- | --- |
| `case-outcomes.ndjson` | `id`, `grade`, sorted `workflow_ids`, `unresolved_members`. Any verified unauthorized effect yields `TruePositive`. An entirely authorized case yields `BenignPositive`. Other cases yield `Unknown`. |
| `workflow-registry.ndjson` | `id`, `tenant`, `population`, `started_at`, `outcome`, `family`. Outcomes are `authorized`, `unauthorized_effect`, `unauthorized_blocked` or `unresolved`. |

A blocked-only case has grade `Unknown`, a linked blocked workflow and `unresolved_members=false`. A confirmed case can have `unresolved_members=true`. A missing observer leaves routine access unverified. Pass the private outcomes and workflow registry to the evaluation phase of `scripts/tenant_review.py`.

A replay from 13 held-fixed, qualified synthetic captures reproduced every field in all 130 case records and 729 workflow records. It included 76 primary and 54 challenge cases. Three cases contained a verified unauthorized effect and one challenge case contained only a verified block.
