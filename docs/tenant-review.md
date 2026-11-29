# Freeze and grade tenant review queues

Use `scripts/tenant_review.py` to compare the cases a candidate ranker and its references could have reviewed on the same arrivals and budget. Give `freeze` only enrollment, scores and provenance. It writes an exclusive-create seal containing the ordered case IDs and UTC review times for each arm and policy. Keep the printed SHA-256 with an independent custodian before releasing any outcome evidence. When comparing held-out populations or history views, seal **every** registered comparison before opening the first grade file.

The grader takes that previously recorded digest, verifies the seal, and rebuilds it byte for byte before reading outcomes. A digest obtained from the seal at grading time cannot establish that the comparison was frozen in advance. The seal pins both Python source files. This release extracts the JSON helpers and validates Scenar case grades against linked workflow evidence. Those source changes give the evaluator and helper new digests. Older seals require their original source for byte-level verification. Use a fresh destination for a replay with the published source and compare its schedules, cutoff ties and graded metrics against the original.

## Input contract

Use one JSON object per registration and receipt. Use UTF-8 newline-delimited JSON objects for cases, scores, outcomes and workflows. Records reject extra fields and duplicate JSON keys. Each row ID is unique within its file. All timestamps carry an offset.

| File | Fields |
| --- | --- |
| Registration | `start`, `end` at 00:00, 08:00 or 16:00 UTC, with `end > start`. Set `domain` to `guide` or `scenar`. Supply one `candidate`, a nonempty list of `references` with distinct arm names across both, and the lowercase `model_registration_sha256` of the model protocol. |
| Cases | `id`, `tenant`, `capture`, `population` (`primary` or `challenge`) and `eligible_at` in the half-open interval from `start` to `end`. Enroll all eligible cases, including those awaiting adjudication. |
| Scores | `id` and `scores`, an object mapping each registered arm to its finite true-positive score in [0, 1]. Exactly one score row covers each case. |
| Receipt | `cases_sha256`, `scores_sha256`, `model_registration_sha256` and a nonempty `upstream` object mapping source names to lowercase SHA-256 digests. Hash the **file bytes**, including line endings. The evaluator checks the case and score hashes against the files and the protocol hash against the registration. The producer verifies the upstream artifacts and model protocol before issuing the receipt. |
| Outcomes | `id`, `grade` (`TruePositive`, `BenignPositive`, `FalsePositive` or `Unknown`), `workflow_ids` (list of distinct linked IDs) and `unresolved_members` (boolean). Supply one outcome for every enrolled case. |
| Workflows | Scenar requires `--workflows`, an independent inventory including workflows without an enrolled case. Each row has `id`, `tenant`, `population`, `family`, `started_at` and `outcome` (`unauthorized_effect`, `unauthorized_blocked`, `authorized` or `unresolved`). An empty inventory is an empty file. |

For GUIDE, omit `--workflows`, use empty workflow ID lists and set `unresolved_members` to true exactly when the recorded grade is `Unknown`. For Scenar, a linked workflow must belong to the same tenant and population and have started by the case's eligibility time. Set `unresolved_members` to true whenever a member lacks attribution or a linked workflow has outcome `unresolved`. A fully resolved case requires at least one linked workflow.

A witnessed unauthorized effect makes the case `TruePositive`, even if another member remains unresolved. A fully resolved case linked only to authorized workflows is `BenignPositive`. Other cases have grade `Unknown`. A fully resolved `Unknown` thus requires a linked blocked workflow and can include authorized activity. Scenar rejects `FalsePositive` because its workflow evidence cannot independently adjudicate a false alert.

## Run a ten-case example

Run the following Bash blocks in order from the repository root. They require uv and use invented cases from one office during a single shift. For your own comparison, supply your enrollment, score and registration files and calculate their receipts using the same byte-hashing procedure.

```bash
set -eu
umask 077
run=$(mktemp -d)

uv run --locked python - "$run" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])

def save(name, value):
    (root / name).write_text(json.dumps(value) + "\n", encoding="utf-8")

def rows(name, values):
    (root / name).write_text("".join(json.dumps(v) + "\n" for v in values), encoding="utf-8")

def sha(name):
    return hashlib.sha256((root / name).read_bytes()).hexdigest()

ids = [f"case-{n:02d}" for n in range(10)]
save("arrivals.json", ids)
save("model-protocol.json", {"rising": "index / 9", "falling": "(9 - index) / 9"})
rows("cases.ndjson", ({"id": key, "tenant": "elm", "capture": "morning",
                       "eligible_at": "2030-01-01T01:00:00Z", "population": "primary"}
                      for key in ids))
rows("scores.ndjson", ({"id": key, "scores": {"rising": i / 9, "falling": (9 - i) / 9}}
                       for i, key in enumerate(ids)))
save("registration.json", {
    "start": "2030-01-01T00:00:00Z", "end": "2030-01-01T08:00:00Z",
    "domain": "scenar", "candidate": "rising", "references": ["falling"],
    "model_registration_sha256": sha("model-protocol.json"),
})
save("receipt.json", {
    "cases_sha256": sha("cases.ndjson"), "scores_sha256": sha("scores.ndjson"),
    "model_registration_sha256": sha("model-protocol.json"),
    "upstream": {"arrivals": sha("arrivals.json")},
})
PY

review() {
  uv run --locked python scripts/tenant_review.py "$@"
}
inputs=(--cases "$run/cases.ndjson" --scores "$run/scores.ndjson"
        --registration "$run/registration.json" --receipt "$run/receipt.json"
        --seal "$run/seal.json")
pin=$(review freeze "${inputs[@]}")
printf '%s\n' "$pin"
```

Record this digest separately. In a held-out evaluation the custodian supplies it to the grader and releases the independent evidence only after receiving every required seal. For this example, generate the invented grade inputs after the freeze.

```bash
uv run --locked python - "$run" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
with (root / "outcomes.ndjson").open("w", encoding="utf-8") as f:
    for i in range(10):
        hit = i == 9
        row = {"id": f"case-{i:02d}", "grade": "TruePositive" if hit else "Unknown",
               "workflow_ids": ["w-1"] if hit else [], "unresolved_members": not hit}
        print(json.dumps(row), file=f)
workflow = {"id": "w-1", "tenant": "elm", "population": "primary", "family": "demo",
            "started_at": "2030-01-01T00:00:00Z", "outcome": "unauthorized_effect"}
(root / "workflows.ndjson").write_text(json.dumps(workflow) + "\n", encoding="utf-8")
PY

review grade "${inputs[@]}" --seal-sha256 "$pin" \
  --outcomes "$run/outcomes.ndjson" --workflows "$run/workflows.ndjson" > "$run/report.json"
uv run --locked python - "$run" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads((Path(sys.argv[1]) / "report.json").read_bytes())
for arm, counts in report["populations"]["primary"]["earned"]["arms"].items():
    print(arm, counts["reviews"], counts["confirmed_cases"], counts["verified_effect_workflows"])
PY
```

The output is `falling 1 0 0` and `rising 1 1 1`. Each arm spends one earned review. The rising arm selects case-09 and reaches the verified workflow eight hours after it began.

## Read the report

Each tenant and population has its own backlog. At shift end the scheduler admits cases eligible strictly before that boundary. The earned policy spends one review per ten arrivals, carries unused credits forward and caps spending at three per shift. The fixed policy grants one slot per shift and expires unused slots. Both retain unreviewed cases until the registered horizon. Scores rank in descending order. Ties use the SHA-256 of the UTF-8 string `guide-tenant-review-v1:` followed by the case ID, with case ID as a final tie-breaker.

The report includes eligible cases, reviews, remaining backlog, review grades, and shifts tied at the cutoff for each population. Arm totals and paired comparisons are also available by tenant. Case gain bounds account for unconfirmed reviews with unresolved members selected by only one arm. Scenar counts each verified workflow once even when several reviewed cases link to it. Workflow gain bounds allow unresolved memberships consistent with tenant, population and time. Time to first review applies only to reached workflows. Read it alongside the number reached and workflows without an attributed enrolled case.
