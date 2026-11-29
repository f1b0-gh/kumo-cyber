"""Exercise the handoff from Scenar occurrence evidence to a frozen review queue."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def run_tool(script, *args):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), *map(str, args)],
        capture_output=True,
        check=True,
        text=True,
    ).stdout


def write_rows(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class WorkflowReviewTest(unittest.TestCase):
    def test_grade_scored_queues_using_only_the_grader_outputs(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            cases = work / "cases.ndjson"
            scores = work / "scores.ndjson"
            protocol = work / "model-protocol.json"
            registration = work / "registration.json"
            receipt = work / "receipt.json"
            seal = work / "seal.json"

            case_ids = [f"case-{i:02d}" for i in range(1, 7)]
            write_rows(
                cases,
                (
                    {
                        "id": key,
                        "tenant": "tenant-a",
                        "eligible_at": "2030-01-01T00:15:00Z",
                        "population": "primary",
                        "capture": "capture-01",
                    }
                    for key in case_ids
                ),
            )
            # Fixed toy rankings exercise different first reviews in a single shift.
            orders = {
                "candidate": [3, 1, 2, 4, 5, 6],
                "reference": [4, 2, 3, 1, 5, 6],
            }
            write_rows(protocol, [orders])
            write_rows(
                scores,
                (
                    {
                        "id": key,
                        "scores": {
                            arm: 1 - order.index(i) / 6 for arm, order in orders.items()
                        },
                    }
                    for i, key in enumerate(case_ids, start=1)
                ),
            )
            write_rows(
                registration,
                [
                    {
                        "domain": "scenar",
                        "start": "2030-01-01T00:00:00Z",
                        "end": "2030-01-01T08:00:00Z",
                        "candidate": "candidate",
                        "references": ["reference"],
                        "model_registration_sha256": sha256(protocol),
                    }
                ],
            )
            # The evidence custodian supplies this digest before rankings are frozen.
            export = ROOT / "tests/test_scenar_export.json"
            evidence_digest = sha256(export)
            write_rows(
                receipt,
                [
                    {
                        "cases_sha256": sha256(cases),
                        "scores_sha256": sha256(scores),
                        "model_registration_sha256": sha256(protocol),
                        "upstream": {"scenar_export": evidence_digest},
                    }
                ],
            )
            public_inputs = [
                "--cases",
                cases,
                "--scores",
                scores,
                "--receipt",
                receipt,
                "--registration",
                registration,
                "--seal",
                seal,
            ]
            pin = run_tool("tenant_review.py", "freeze", *public_inputs).strip()
            self.assertEqual(pin, sha256(seal))

            self.assertEqual(
                sha256(receipt), json.loads(seal.read_bytes())["inputs"]["receipt"]
            )
            recorded = json.loads(receipt.read_bytes())["upstream"]["scenar_export"]
            private = work / "private"
            run_tool("scenar_grading.py", export, private, "--export-sha256", recorded)
            result = json.loads(
                run_tool(
                    "tenant_review.py",
                    "grade",
                    *public_inputs,
                    "--seal-sha256",
                    pin,
                    "--outcomes",
                    private / "case-outcomes.ndjson",
                    "--workflows",
                    private / "workflow-registry.ndjson",
                )
            )
            primary = result["populations"]["primary"]
            self.assertEqual(primary["eligible"], 6)
            self.assertEqual(primary["earned"]["arms"]["candidate"]["reviews"], 0)
            picked = primary["fixed"]["arms"]
            self.assertEqual(picked["candidate"]["reviews"], 1)
            self.assertEqual(picked["candidate"]["verified_effect_workflows"], 1)
            self.assertEqual(picked["reference"]["verified_blocked_workflows"], 1)
            self.assertEqual(picked["reference"]["confirmed_cases"], 0)


if __name__ == "__main__":
    unittest.main()
