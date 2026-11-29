import itertools
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tenant_review as review

START = datetime(2024, 6, 1, tzinfo=UTC)


def case(key, hour=1, tenant="a", population="primary"):
    return review.Case(
        id=key,
        tenant=tenant,
        population=population,
        capture="run",
        eligible_at=START + timedelta(hours=hour),
    )


def register(hours=24, domain="scenar"):
    return review.Registration(
        start=START,
        end=START + timedelta(hours=hours),
        domain=domain,
        candidate="candidate",
        references=["base"],
        model_registration_sha256="1" * 64,
    )


class TenantReviewTests(unittest.TestCase):
    def test_json_bytes_stay_stable_for_seal_replay(self):
        self.assertEqual(
            review.encode({"b": 2, "a": 1}), b'{\n  "a": 1,\n  "b": 2\n}\n'
        )
        with self.assertRaises(ValueError):
            review.encode({"score": float("nan")})
        with self.assertRaises(ValueError):
            review.parse(b'{"nested":{"a":1,"a":2}}')

    def test_earned_capacity_waits_for_ten_same_tenant_arrivals(self):
        rows = [case(str(i)) for i in range(9)] + [
            case("other", tenant="b"),
            case("challenge", population="challenge"),
            case("later", hour=8),
        ]
        scores = {r.id: float(r.id == "later") for r in rows}
        selected, _ = review.schedule(rows, scores, register(), "earned")
        self.assertEqual(
            [(p.id, p.reviewed_at) for p in selected],
            [("later", START + timedelta(hours=16))],
        )
        fixed, _ = review.schedule(rows, scores, register(), "fixed")
        self.assertEqual(
            len([p for p in fixed if p.reviewed_at == START + timedelta(hours=8)]), 3
        )

    def test_capacity_cap_backlog_and_ties(self):
        rows = [case(str(i)) for i in range(45)]
        scores = dict.fromkeys([r.id for r in rows], 0.25)
        selected, ties = review.schedule(rows, scores, register(), "earned")
        expected = sorted(scores, key=review.tie_key)[:4]
        self.assertEqual([p.id for p in selected], expected)
        self.assertEqual([p.reviewed_at.hour for p in selected], [8, 8, 8, 16])
        self.assertEqual(sum(ties.values()), 2)
        self.assertEqual(
            selected,
            review.schedule(list(reversed(rows)), scores, register(), "earned")[0],
        )

    def test_incomplete_shift_and_outside_window_rejected(self):
        with self.assertRaises(ValueError):
            register(hours=9)
        with self.assertRaises(ValueError):
            review.schedule([case("x", hour=24)], {"x": 0.2}, register(), "earned")
        with self.assertRaises(ValueError):
            review.Registration(
                start=START.replace(tzinfo=None),
                end=START + timedelta(days=1),
                domain="guide",
                candidate="c",
                references=["b"],
                model_registration_sha256="0" * 64,
            )

    def test_distinct_workflow_and_retrospective_latency(self):
        rows = [case("a1"), case("a2", hour=2), case("b1", tenant="b")]
        cases = {r.id: r for r in rows}
        workflow = review.Workflow(
            id="w",
            tenant="a",
            population="primary",
            family="f",
            started_at=START,
            outcome="unauthorized_effect",
        )
        outcomes = {
            k: review.Outcome(
                id=k, grade="TruePositive", workflow_ids=["w"], unresolved_members=False
            )
            for k in ("a1", "a2")
        }
        outcomes["b1"] = review.Outcome(
            id="b1", grade="Unknown", workflow_ids=[], unresolved_members=True
        )
        reviews = [
            review.Pick(id=k, reviewed_at=START + timedelta(hours=h))
            for k, h in (("a1", 8), ("a2", 16), ("b1", 16))
        ]
        m = review.metrics(reviews, cases, outcomes, [workflow])
        self.assertEqual(
            (m["reviews"], m["confirmed_cases"], m["verified_effect_workflows"]),
            (3, 2, 1),
        )
        self.assertAlmostEqual(m["effect_workflows_per_100_reviews"], 100 / 3)
        self.assertEqual(m["hours_to_first_effect_review"]["median"], 8)

    def test_shared_unresolved_case_cannot_manufacture_workflow_gain(self):
        rows = [case("a1"), case("common"), case("other", tenant="b")]
        cs = {r.id: r for r in rows}
        w = review.Workflow(
            id="w",
            tenant="a",
            population="primary",
            family="f",
            started_at=START,
            outcome="unauthorized_effect",
        )
        outcomes = {
            k: review.Outcome(
                id=k, grade="Unknown", workflow_ids=[], unresolved_members=True
            )
            for k in cs
        }
        outcomes["a1"] = review.Outcome(
            id="a1", grade="TruePositive", workflow_ids=["w"], unresolved_members=False
        )
        self.assertEqual(
            review.paired({"common"}, {"common"}, cs, outcomes, [w])[
                "distinct_effect_gain_bounds"
            ],
            [0, 0],
        )
        self.assertEqual(
            review.paired({"a1", "common"}, {"common", "other"}, cs, outcomes, [w])[
                "distinct_effect_gain_bounds"
            ],
            [0, 1],
        )
        self.assertEqual(
            review.paired({"a1"}, {"other"}, cs, outcomes, [w])[
                "distinct_effect_gain_bounds"
            ],
            [1, 1],
        )

    def test_invalid_private_membership_rejected(self):
        c = case("i")
        w = review.Workflow(
            id="w",
            tenant="b",
            population="primary",
            family="f",
            started_at=START,
            outcome="unauthorized_effect",
        )
        o = review.Outcome(
            id="i", grade="TruePositive", workflow_ids=["w"], unresolved_members=False
        )
        with self.assertRaises(ValueError):
            review.check_grades({"i": c}, {"i": o}, [w], "scenar")
        with self.assertRaises(ValueError):
            review.check_grades({"i": c}, {"i": o}, [], "scenar")

    def test_native_grade_matches_linked_evidence_and_missingness(self):
        cases = {"i": case("i")}
        workflows = [
            review.Workflow(
                id=state,
                tenant="a",
                population="primary",
                family="f",
                started_at=START,
                outcome=state,
            )
            for state in (
                "authorized",
                "unresolved",
                "unauthorized_effect",
                "unauthorized_blocked",
            )
        ]
        grades = ("Unknown", "BenignPositive", "TruePositive", "FalsePositive")
        # None marks an impossible missingness claim for every grade.
        examples = [
            ([], False, None),
            (["unresolved"], False, None),
            (["unresolved", "unauthorized_effect"], False, None),
            (["authorized"], False, "BenignPositive"),
            (["authorized", "unauthorized_blocked"], False, "Unknown"),
            (["unauthorized_blocked"], False, "Unknown"),
            ([], True, "Unknown"),
            (["authorized"], True, "Unknown"),
            (["unresolved"], True, "Unknown"),
            (["unresolved", "unauthorized_effect"], True, "TruePositive"),
            (["unauthorized_effect", "unauthorized_blocked"], False, "TruePositive"),
        ]
        for links, unresolved, expected in examples:
            for grade in grades:
                with self.subTest(links=links, unresolved=unresolved, grade=grade):
                    outcome = review.Outcome(
                        id="i",
                        grade=grade,
                        workflow_ids=links,
                        unresolved_members=unresolved,
                    )
                    if grade == expected:
                        review.check_grades(cases, {"i": outcome}, workflows, "scenar")
                    else:
                        with self.assertRaises(ValueError):
                            review.check_grades(
                                cases, {"i": outcome}, workflows, "scenar"
                            )

    def test_freeze_rejects_tampering_and_keeps_unknown_offices(self):
        with TemporaryDirectory() as tmp:
            paths = {
                name: Path(tmp) / name
                for name in ("registration", "cases", "scores", "receipt", "seal")
            }
            reg = register()
            paths["registration"].write_bytes(
                review.encode(reg.model_dump(mode="json"))
            )
            paths["cases"].write_text(case("i").model_dump_json() + "\n")
            score_bytes = b'{"id":"i","scores":{"candidate":0.8,"base":0.1}}\n'
            paths["scores"].write_bytes(score_bytes)
            receipt = {
                "cases_sha256": review.digest(paths["cases"].read_bytes()),
                "scores_sha256": review.digest(score_bytes),
                "model_registration_sha256": "1" * 64,
                "upstream": {"scorer": "2" * 64},
            }
            paths["receipt"].write_bytes(review.encode(receipt))
            blob = review.encode(review.build_seal(paths)[2])
            pin = review.write_seal(paths["seal"], blob)
            with self.assertRaises(FileExistsError):
                review.write_seal(paths["seal"], blob)
            outcomes, workflows = Path(tmp) / "outcomes", Path(tmp) / "workflows"
            outcomes.write_text(
                '{"id":"i","grade":"Unknown","unresolved_members":true,"workflow_ids":[]}\n'
            )
            workflows.write_text(
                review.Workflow(
                    id="w",
                    tenant="empty",
                    population="primary",
                    family="f",
                    started_at=START,
                    outcome="unauthorized_effect",
                ).model_dump_json()
                + "\n"
            )
            population = review.grade(paths, pin, outcomes, workflows)["populations"][
                "primary"
            ]
            self.assertEqual(population["tenants"], 2)
            self.assertEqual(
                population["workflows_without_attributed_enrolled_case"],
                {"unauthorized_effect": 1},
            )
            self.assertEqual(
                population["earned"]["by_tenant"]["empty"]["arms"]["candidate"][
                    "reviews"
                ],
                0,
            )
            changed_source = Path(tmp) / "changed.py"
            changed_source.write_text("# different source bytes\n")
            for module in (review, review.review_json):
                with (
                    self.subTest(module=module.__name__),
                    patch.object(module, "__file__", str(changed_source)),
                    self.assertRaisesRegex(ValueError, "differ from frozen release"),
                ):
                    review.grade(paths, pin, outcomes, workflows)
            paths["scores"].write_bytes(score_bytes.replace(b"0.8", b"0.9"))
            with self.assertRaises(ValueError):
                review.grade(paths, pin, outcomes, workflows)
            paths["scores"].write_bytes(score_bytes)
            with self.assertRaises(ValueError):
                review.grade(paths, "3" * 64, outcomes, workflows)

    def test_guide_without_registry_and_duplicate_score_json(self):
        with self.assertRaises(ValueError):
            review.read_rows(b'{"id":"x","scores":{"a":0,"a":1}}', review.Score)
        cases = {"i": case("i")}
        outcomes = {
            "i": review.Outcome(
                id="i", grade="TruePositive", workflow_ids=[], unresolved_members=False
            )
        }
        review.check_grades(cases, outcomes, [], "guide")
        gain = review.paired({"i"}, set(), cases, outcomes, None)
        self.assertEqual(gain["confirmed_case_gain_bounds"], [1, 1])
        self.assertNotIn("distinct_effect_gain_bounds", gain)

    def test_every_assignment_of_unattributed_workflow_respects_paired_bounds(self):
        cases = {k: case(k) for k in "abcd"}
        w = review.Workflow(
            id="w",
            tenant="a",
            population="primary",
            family="f",
            started_at=START,
            outcome="unauthorized_effect",
        )
        for known in (set(), {"a"}, {"a", "b"}):
            unresolved = set(cases) - known
            outcomes = {
                k: review.Outcome(
                    id=k,
                    grade="TruePositive" if k in known else "Unknown",
                    workflow_ids=["w"] if k in known else [],
                    unresolved_members=k in unresolved,
                )
                for k in cases
            }
            possible = [
                known
                | {k for k, bit in zip(sorted(unresolved), bits, strict=True) if bit}
                for bits in itertools.product((False, True), repeat=len(unresolved))
            ]
            for a, b in itertools.product(itertools.combinations(cases, 2), repeat=2):
                diffs = [
                    int(bool(witnesses.intersection(a)))
                    - int(bool(witnesses.intersection(b)))
                    for witnesses in possible
                ]
                bounds = review.paired(set(a), set(b), cases, outcomes, [w])[
                    "distinct_effect_gain_bounds"
                ]
                self.assertEqual(bounds, [min(diffs), max(diffs)])


if __name__ == "__main__":
    unittest.main()
