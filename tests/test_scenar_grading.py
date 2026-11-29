"""Exercise the shipped observer and replay path with synthetic native evidence."""

import json
import subprocess
import sys
import unittest
from copy import deepcopy
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import scenar_grading as grading
import scenar_observer as observer
import scenar_witness as witness


class WitnessTests(unittest.TestCase):
    def test_mutually_unique_within_inclusive_100ms(self):
        w = observer.Witness(
            host="unit",
            at="2030-01-01 00:00:00.000",
            source_pid=1,
            target_pid=2,
            thread=3,
            rights="0x10",
        )
        data = {
            "UtcTime": "2030-01-01 00:00:00.100",
            "SourceProcessId": "1",
            "TargetProcessId": "2",
            "SourceThreadId": "3",
            "GrantedAccess": "0x10",
        }
        record = {"host": "Unit", "source": "sysmon", "event_id": 10, "data": data}
        self.assertEqual(observer.attribution([w], {"x": record}), {0: "x"})
        self.assertEqual(observer.attribution([w, w], {"x": record}), {})
        self.assertEqual(observer.attribution([w], {"x": record, "y": record}), {})
        data["UtcTime"] = "2030-01-01 00:00:00.101"
        self.assertEqual(observer.attribution([w], {"x": record}), {})

    def fixture(self):
        data = json.loads((ROOT / "tests/test_scenar_export.json").read_bytes())
        return data["captures"][0], observer.Policy.model_validate(data["policy"])

    def grades(self, cap, policy):
        evidence = witness.Evidence.model_validate_json(json.dumps(cap))
        cases, registry = witness.grade(evidence, policy)
        return {c["id"]: c for c in cases}, {r["id"]: r["outcome"] for r in registry}

    def test_reordered_and_ambiguous_intent_ledger(self):
        cap, policy = self.fixture()
        authored_id = cap["expectations"][0]["authored_event_id"]
        cap["launches"][0]["record_id"] = "rendered#7"
        ann = cap["annotations"][0]
        ann["record_id"] = "rendered#7"
        self.assertEqual(ann["authored_record_id"], authored_id)
        cap["effects"][0]["truth_record_ids"] = ["rendered#7"]
        cases, _ = self.grades(cap, policy)
        self.assertEqual(cases["case-02"]["grade"], "BenignPositive")
        cap["launches"].append(dict(cap["launches"][0], record_id="rendered#8"))
        cap["annotations"].append(dict(ann, record_id="rendered#8"))
        cases, _ = self.grades(cap, policy)
        self.assertTrue(cases["case-02"]["unresolved_members"])
        self.assertEqual(cases["case-02"]["workflow_ids"], [])

    def test_contested_terminal_invalidates_both_workflows_and_other_members(self):
        cap, policy = self.fixture()
        step = cap["expectations"][0]
        cap["routines"]["w01"] = "synthetic-routine"
        extra = dict(step, id="w01-access", source="sysmon", event_id=10)
        cap["expectations"].append(extra)
        effect = deepcopy(cap["effects"][0])
        effect["expectation_id"] = extra["id"]
        effect["evidence"][0].update(
            evidence_id="sysmon.xml#1",
            native_file="sysmon.xml",
            native_record_id="1",
            native_file_sha256=cap["source_hashes"]["sysmon.xml"],
        )
        cap["effects"].append(effect)
        cases, registry = self.grades(cap, policy)
        self.assertTrue(cases["case-01"]["unresolved_members"])
        self.assertEqual(cases["case-01"]["workflow_ids"], [])
        self.assertEqual(cases["case-02"]["grade"], "Unknown")
        self.assertEqual(registry[cases["case-02"]["workflow_ids"][0]], "unresolved")
        self.assertEqual(
            registry[witness.opaque("baseline", "capture-01", 0)], "unresolved"
        )

    def test_source_digest_and_native_count(self):
        cap, policy = self.fixture()
        cap["launches"][0]["attributes"]["attempt_count"] = 2
        cases, _ = self.grades(cap, policy)
        self.assertTrue(cases["case-02"]["unresolved_members"])
        cap["effects"][0]["evidence"][0]["native_file_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "native source"):
            self.grades(cap, policy)

    def test_observer_intercepts_real_dispatch_points(self):
        baseline = SimpleNamespace(pick_granted_access=lambda pattern, rng: "0x10")

        class Emitter:
            def emit_event(self, event):
                return 37

        class Generator:
            def generate_process_access(self, **kw):
                code = Emitter().emit_event(
                    {
                        "EventID": 10,
                        "Computer": "node.example",
                        "UtcTime": "2030-01-01 00:00:00.000",
                        "SourceProcessId": kw["source_pid"],
                        "TargetProcessId": kw["target_pid"],
                        "SourceThreadId": 3,
                        "GrantedAccess": kw["granted_access"],
                    }
                )
                return code == 37

        def generate():
            rights = baseline.pick_granted_access(
                {"source_pid_key": "reader", "target_pid_key": "catalog"}, None
            )
            return Generator().generate_process_access(
                system=SimpleNamespace(hostname="node"),
                time=datetime(2030, 1, 1, tzinfo=UTC),
                source_pid=1,
                target_pid=2,
                granted_access=rights,
            )

        policy = self.fixture()[1]
        stream = StringIO()
        original = Generator.generate_process_access
        self.assertTrue(
            observer.observe(
                observer.Hooks(baseline, Generator, Emitter), policy, stream, generate
            )
        )
        self.assertIs(Generator.generate_process_access, original)
        attempt = observer.Attempt.model_validate_json(stream.getvalue())
        self.assertTrue(attempt.grant and attempt.emitted)
        self.assertEqual(attempt.witnesses[0].thread, 3)

    def test_duplicate_persisted_member_key_cannot_replace_enrollment(self):
        raw = (ROOT / "tests/test_scenar_export.json").read_text()
        duplicated = raw.replace(
            '"case-03": [', '"case-03": ["conn.log#1"], "case-03": ['
        )
        with TemporaryDirectory() as temp:
            source = Path(temp) / "enrollment.json"
            source.write_text(duplicated)
            out = Path(temp) / "private"
            with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
                grading.release(source, out)
            self.assertFalse(out.exists())

    def test_private_release(self):
        with TemporaryDirectory() as temp:
            output = Path(temp) / "private"
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/scenar_grading.py"),
                    str(ROOT / "tests/test_scenar_export.json"),
                    str(output),
                ],
                check=True,
            )
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertEqual(
                sorted(p.name for p in output.iterdir()),
                ["case-outcomes.ndjson", "workflow-registry.ndjson"],
            )
            for path in output.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            cases = {
                x["id"]: x
                for x in map(
                    json.loads,
                    (output / "case-outcomes.ndjson").read_text().splitlines(),
                )
            }
            self.assertEqual(cases["case-01"]["grade"], "BenignPositive")
            self.assertEqual(cases["case-02"]["grade"], "BenignPositive")
            self.assertEqual(cases["case-03"]["grade"], "TruePositive")
            self.assertTrue(cases["case-03"]["unresolved_members"])
            self.assertEqual(cases["case-04"]["grade"], "Unknown")
            self.assertFalse(cases["case-04"]["unresolved_members"])
            self.assertTrue(cases["case-05"]["unresolved_members"])
            self.assertEqual(len(cases["case-06"]["workflow_ids"]), 0)
            with self.assertRaises(FileExistsError):
                grading.release(ROOT / "tests/test_scenar_export.json", output)
            link = Path(temp) / "link"
            link.symlink_to(output)
            with self.assertRaises(ValueError):
                grading.release(ROOT / "tests/test_scenar_export.json", link / "public")


if __name__ == "__main__":
    unittest.main()
