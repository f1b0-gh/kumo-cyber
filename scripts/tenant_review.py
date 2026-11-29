"""Freeze tenant-local review schedules, then join independent outcome evidence."""

import argparse
import hashlib
import heapq
import os
from collections import Counter, defaultdict
from datetime import UTC, timedelta
from pathlib import Path
from statistics import median
from tempfile import NamedTemporaryFile
from typing import Annotated, Literal

import review_json
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from review_json import digest, encode, parse

Name = Annotated[str, Field(min_length=1)]
Hash = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Probability = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
Population = Literal["primary", "challenge"]
SHIFT = timedelta(hours=8)
POLICIES = ("earned", "fixed")
TIE_SALT = "guide-tenant-review-v1:"


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Registration(Record):
    start: AwareDatetime
    end: AwareDatetime
    domain: Literal["guide", "scenar"]
    candidate: Name
    references: Annotated[list[Name], Field(min_length=1)]
    model_registration_sha256: Hash

    @model_validator(mode="after")
    def calendar_and_arms(self):
        for value in (self.start, self.end):
            utc = value.astimezone(UTC)
            if utc.hour % 8 or utc.minute or utc.second or utc.microsecond:
                raise ValueError("Expected complete eight-hour UTC review shifts")
        names = [self.candidate, *self.references]
        if self.end <= self.start or len(names) != len(set(names)):
            raise ValueError("Invalid review horizon or duplicate arm")
        return self


class Receipt(Record):
    cases_sha256: Hash
    scores_sha256: Hash
    model_registration_sha256: Hash
    upstream: Annotated[dict[Name, Hash], Field(min_length=1)]


class Case(Record):
    id: Name
    tenant: Name
    eligible_at: AwareDatetime
    population: Population
    capture: Name


class Score(Record):
    id: Name
    scores: dict[Name, Probability]


class Outcome(Record):
    id: Name
    grade: Literal["TruePositive", "BenignPositive", "FalsePositive", "Unknown"]
    workflow_ids: list[Name]
    unresolved_members: bool


class Workflow(Record):
    id: Name
    tenant: Name
    population: Population
    family: Name
    started_at: AwareDatetime
    outcome: Literal[
        "unauthorized_effect", "unauthorized_blocked", "authorized", "unresolved"
    ]


class Pick(Record):
    id: Name
    reviewed_at: AwareDatetime


def tie_key(case_id):
    return hashlib.sha256((TIE_SALT + case_id).encode()).digest(), case_id


def schedule(rows, scores, registration, policy):
    """Allocate review capacity to each tenant within one population at a time."""
    if policy not in POLICIES:
        raise ValueError("Unknown capacity policy")
    groups = defaultdict(list)
    by_id = set()
    for row in rows:
        if not registration.start <= row.eligible_at < registration.end:
            raise ValueError("Case outside registered review interval")
        if row.id in by_id:
            raise ValueError("Duplicate case")
        groups[row.population, row.tenant].append(row)
        by_id.add(row.id)
    if by_id != scores.keys():
        raise ValueError("Score coverage differs from enrollment")
    selected, cutoff_ties = [], Counter()
    for group, arrivals in sorted(groups.items()):
        arrivals.sort(key=lambda row: (row.eligible_at, row.id))
        pending = []
        pos = credits = 0
        clock = registration.start.astimezone(UTC) + SHIFT
        while clock <= registration.end:
            while pos < len(arrivals) and arrivals[pos].eligible_at < clock:
                key = arrivals[pos].id
                heapq.heappush(pending, (-scores[key], *tie_key(key)))
                pos += 1
                credits += 1
            slots = min(3, credits // 10) if policy == "earned" else 1
            last_score = None
            for _ in range(min(slots, len(pending))):
                last_score, _, key = heapq.heappop(pending)
                selected.append(Pick(id=key, reviewed_at=clock))
                if policy == "earned":
                    credits -= 10
            if pending and last_score == pending[0][0]:
                cutoff_ties[group] += 1
            clock += SHIFT
    selected.sort(key=lambda pick: pick.reviewed_at)
    return selected, cutoff_ties


def read_model(raw, model):
    # Pydantic accepts typed ISO timestamps in JSON. Check duplicate keys first.
    parse(raw)
    return model.model_validate_json(raw)


def read_rows(raw, model):
    result = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        row = read_model(line, model)
        if row.id in result:
            raise ValueError("Duplicate row identity in " + model.__name__)
        result[row.id] = row
    return result


def build_seal(paths):
    inputs = {
        name: paths[name].read_bytes()
        for name in ("cases", "scores", "registration", "receipt")
    }
    pins = {name: digest(raw) for name, raw in inputs.items()}
    reg = read_model(inputs["registration"], Registration)
    receipt = read_model(inputs["receipt"], Receipt)
    if (
        receipt.cases_sha256,
        receipt.scores_sha256,
        receipt.model_registration_sha256,
    ) != (pins["cases"], pins["scores"], reg.model_registration_sha256):
        raise ValueError(
            "Public enrollment, scores or model registration differ from receipt"
        )
    cases = read_rows(inputs["cases"], Case)
    scores = read_rows(inputs["scores"], Score)
    arms = [reg.candidate, *reg.references]
    if cases.keys() != scores.keys() or any(
        set(row.scores) != set(arms) for row in scores.values()
    ):
        raise ValueError("Every registered model must score exactly the enrolled cases")
    queues, ties = {}, {}
    for policy in POLICIES:
        queues[policy], ties[policy] = {}, {}
        for arm in arms:
            arm_scores = {key: row.scores[arm] for key, row in scores.items()}
            picks, counts = schedule(cases.values(), arm_scores, reg, policy)
            queues[policy][arm] = [pick.model_dump(mode="json") for pick in picks]
            ties[policy][arm] = [
                {"population": pop, "tenant": tenant, "shifts": count}
                for (pop, tenant), count in sorted(counts.items())
            ]
    pins["evaluator"] = digest(Path(__file__).read_bytes())
    pins["json_helpers"] = digest(Path(review_json.__file__).read_bytes())
    seal = {"inputs": pins, "schedules": queues, "shifts_tied_at_cutoff": ties}
    return reg, cases, seal


def write_seal(destination, contents):
    with NamedTemporaryFile(dir=destination.parent, delete=False) as pending:
        try:
            pending.write(contents)
            pending.flush()
            os.fsync(pending.fileno())
            os.link(pending.name, destination)
        finally:
            Path(pending.name).unlink(missing_ok=True)
    return digest(contents)


def check_grades(cases, outcomes, workflows, domain):
    if cases.keys() != outcomes.keys():
        raise ValueError("Private outcomes must cover every enrolled case")
    by_id = {w.id: w for w in workflows}
    if len(by_id) != len(workflows) or (domain == "guide" and workflows):
        raise ValueError("Ambiguous workflow inventory or invalid domain")
    for key, outcome in outcomes.items():
        row = cases[key]
        ids = outcome.workflow_ids
        if len(ids) != len(set(ids)) or not set(ids) <= by_id.keys():
            raise ValueError("Unknown or duplicate workflow membership")
        linked = [by_id[wid] for wid in ids]
        if any(
            (w.tenant, w.population) != (row.tenant, row.population)
            or w.started_at > row.eligible_at
            for w in linked
        ):
            raise ValueError(
                "Workflow does not belong to the case's tenant, population or time"
            )
        if domain == "guide":
            if outcome.unresolved_members != (outcome.grade == "Unknown"):
                raise ValueError("GUIDE missingness differs from its grade")
            continue
        states = {w.outcome for w in linked}
        if not outcome.unresolved_members and (not states or "unresolved" in states):
            raise ValueError(
                "A fully resolved case requires linked workflows with known outcomes"
            )
        expected = "Unknown"
        if "unauthorized_effect" in states:
            expected = "TruePositive"
        elif not outcome.unresolved_members and states == {"authorized"}:
            expected = "BenignPositive"
        if outcome.grade != expected:
            raise ValueError(
                f"Scenar workflow evidence requires {expected}, received {outcome.grade}"
            )


def metrics(picks, cases, outcomes, workflows):
    ids = {p.id for p in picks}
    counts = Counter(outcomes[k].grade for k in ids)
    stats = {
        "eligible": len(cases),
        "reviews": len(picks),
        "backlog": len(cases) - len(picks),
        "confirmed_cases": counts["TruePositive"],
        "benign_cases": counts["BenignPositive"],
        "false_positive_cases": counts["FalsePositive"],
        "unknown_cases": counts["Unknown"],
        "reviews_with_unresolved_members": sum(
            outcomes[k].unresolved_members for k in ids
        ),
    }
    if workflows is None:
        return stats
    first = {}
    for pick in picks:
        for workflow_id in outcomes[pick.id].workflow_ids:
            first[workflow_id] = min(
                pick.reviewed_at, first.get(workflow_id, pick.reviewed_at)
            )
    for target, label in (
        ("unauthorized_effect", "effect"),
        ("unauthorized_blocked", "blocked"),
    ):
        available = [w for w in workflows if w.outcome == target]
        delays = [
            (first[w.id] - w.started_at).total_seconds() / 3600
            for w in available
            if w.id in first
        ]
        stats["verified_" + label + "_workflows"] = len(delays)
        stats[label + "_workflows_per_100_reviews"] = (
            100 * len(delays) / len(picks) if picks else None
        )
        stats["hours_to_first_" + label + "_review"] = {
            "n": len(delays),
            "median": median(delays) if delays else None,
            "max": max(delays, default=None),
        }
    return stats


def latest_uncertain_case(keys, cases, outcomes):
    latest = {}
    for k in keys:
        if outcomes[k].unresolved_members:
            row = cases[k]
            group = (row.tenant, row.population)
            latest[group] = max(row.eligible_at, latest.get(group, row.eligible_at))
    return latest


def paired(candidate, reference, cases, outcomes, workflows):
    only_a, only_b, shared = (
        candidate - reference,
        reference - candidate,
        candidate & reference,
    )
    gain = sum(outcomes[k].grade == "TruePositive" for k in only_a) - sum(
        outcomes[k].grade == "TruePositive" for k in only_b
    )

    def uncertain(keys):
        return sum(
            outcomes[k].unresolved_members and outcomes[k].grade != "TruePositive"
            for k in keys
        )

    result = {
        "common_reviews": len(shared),
        "exclusive_reviews": [len(only_a), len(only_b)],
        "exclusive_unresolved": [uncertain(only_a), uncertain(only_b)],
        "known_confirmed_case_gain": gain,
        "confirmed_case_gain_bounds": [
            gain - uncertain(only_b),
            gain + uncertain(only_a),
        ],
    }
    if workflows is None:
        return result
    linked_a = {wid for k in candidate for wid in outcomes[k].workflow_ids}
    linked_b = {wid for k in reference for wid in outcomes[k].workflow_ids}
    uncertain_a, uncertain_b, uncertain_shared = (
        latest_uncertain_case(keys, cases, outcomes)
        for keys in (only_a, only_b, shared)
    )
    for target, label in (
        ("unauthorized_effect", "effect"),
        ("unauthorized_blocked", "blocked"),
    ):
        lower = upper = verified = 0
        for w in workflows:
            if w.outcome != target:
                continue

            group = (w.tenant, w.population)
            a, b = w.id in linked_a, w.id in linked_b
            verified += int(a) - int(b)
            possible_a = group in uncertain_a and uncertain_a[group] >= w.started_at
            possible_b = group in uncertain_b and uncertain_b[group] >= w.started_at
            lo = int(a) - int(b or possible_b)
            hi = int(a or possible_a) - int(b)
            if group in uncertain_shared and uncertain_shared[group] >= w.started_at:
                lo, hi = min(lo, 0), max(hi, 0)
            lower += lo
            upper += hi
        result["known_distinct_" + label + "_gain"] = verified
        result["distinct_" + label + "_gain_bounds"] = [lower, upper]
    return result


def strata(group, acts, registry, outcomes, reg):
    stats = {
        arm: metrics(picks, group, outcomes, registry) for arm, picks in acts.items()
    }
    selected = {arm: {p.id for p in picks} for arm, picks in acts.items()}
    comparisons = {
        ref: paired(
            selected[reg.candidate],
            selected[ref],
            group,
            outcomes,
            registry,
        )
        for ref in reg.references
    }
    for comparison in comparisons.values():
        if registry is not None:
            n = len(selected[reg.candidate])
            comparison["known_extra_effect_workflows_per_100_reviews"] = (
                100 * comparison["known_distinct_effect_gain"] / n if n else None
            )
    return {"arms": stats, "vs": comparisons}


def summarize(reg, cases, seal, outcomes, workflows):
    output = {}
    for population in ("primary", "challenge"):
        members = {k: row for k, row in cases.items() if row.population == population}
        inventory = (
            None
            if reg.domain == "guide"
            else [w for w in workflows if w.population == population]
        )
        tenants = {c.tenant for c in members.values()}
        observed_workflows = {wid for k in members for wid in outcomes[k].workflow_ids}
        if inventory is not None:
            tenants.update(w.tenant for w in inventory)
        result = {"eligible": len(members), "tenants": len(tenants)}
        if inventory is not None:
            result["registered_workflows"] = dict(Counter(w.outcome for w in inventory))
            result["workflows_without_attributed_enrolled_case"] = dict(
                Counter(w.outcome for w in inventory if w.id not in observed_workflows)
            )
        for policy in POLICIES:
            arm_picks = {
                arm: [read_model(encode(p), Pick) for p in picks if p["id"] in members]
                for arm, picks in seal["schedules"][policy].items()
            }

            summary = strata(members, arm_picks, inventory, outcomes, reg)
            offices = {}
            for tenant in sorted(tenants):
                group = {k: row for k, row in members.items() if row.tenant == tenant}
                acts = {
                    arm: [pick for pick in picks if pick.id in group]
                    for arm, picks in arm_picks.items()
                }
                registry = (
                    None
                    if inventory is None
                    else [w for w in inventory if w.tenant == tenant]
                )
                offices[tenant] = strata(group, acts, registry, outcomes, reg)
            summary["by_tenant"] = offices
            summary["shifts_tied_at_cutoff"] = {
                arm: sum(r["shifts"] for r in counts if r["population"] == population)
                for arm, counts in seal["shifts_tied_at_cutoff"][policy].items()
            }
            result[policy] = summary
        output[population] = result
    return output


def grade(paths, expected, outcomes_path, workflows_path):
    saved = paths["seal"].read_bytes()
    if digest(saved) != expected:
        raise ValueError("Review seal differs from its recorded digest")
    reg, cases, seal = build_seal(paths)
    if saved != encode(seal):
        raise ValueError(
            "Public inputs, evaluator or replayed reviews differ from frozen release"
        )
    if (reg.domain == "scenar") != (workflows_path is not None):
        raise ValueError(
            "An independent workflow inventory is required for Scenar only"
        )
    outcome_bytes = outcomes_path.read_bytes()
    outcomes = read_rows(outcome_bytes, Outcome)
    workflow_bytes = workflows_path.read_bytes() if workflows_path is not None else b""
    workflows = list(read_rows(workflow_bytes, Workflow).values())
    check_grades(cases, outcomes, workflows, reg.domain)
    return {
        "domain": reg.domain,
        "seal_sha256": expected,
        "outcomes_sha256": digest(outcome_bytes),
        "workflows_sha256": digest(workflow_bytes)
        if workflows_path is not None
        else None,
        "populations": summarize(reg, cases, seal, outcomes, workflows),
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="stage", required=True)
    for stage in ("freeze", "grade"):
        cmd = sub.add_parser(stage)
        for name in ("cases", "scores", "registration", "receipt", "seal"):
            cmd.add_argument("--" + name, type=Path, required=True)
        if stage == "grade":
            cmd.add_argument("--seal-sha256", required=True)
            cmd.add_argument("--outcomes", type=Path, required=True)
            cmd.add_argument("--workflows", type=Path)
    args = cli.parse_args()
    paths = vars(args)
    if args.stage == "freeze":
        _, _, seal = build_seal(paths)
        print(write_seal(args.seal, encode(seal)))
    else:
        print(
            encode(
                grade(paths, args.seal_sha256, args.outcomes, args.workflows)
            ).decode(),
            end="",
        )


if __name__ == "__main__":
    main()
