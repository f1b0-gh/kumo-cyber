"""Reconcile private launches, source-bound audit references and enrolled case members."""

import json
from collections import Counter, defaultdict
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, StrictBool
from scenar_observer import Attempt, Contract, Policy, attribution

Name = Annotated[str, Field(min_length=1)]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Intent = Literal["benign", "malicious", "unknown"]
Population = Literal["primary", "challenge"]


class Launch(BaseModel):
    record_id: Name
    time: AwareDatetime
    emitted: StrictBool
    attributes: dict


class Annotation(BaseModel):
    record_id: Name
    authored_record_id: str | None
    emitted: StrictBool
    authored_intent: Intent


class Expectation(BaseModel):
    id: Name
    authored_event_id: Name
    source: str
    event_id: str | int


class Reference(BaseModel):
    evidence_id: Name
    native_file: Name
    native_record_id: Name
    native_file_sha256: Digest
    source_time: str


class Effect(BaseModel):
    expectation_id: Name
    status: Literal["observed", "ambiguous", "missing", "unsupported"]
    evidence: list[Reference]
    truth_record_ids: list[str]


class Enrollment(Contract):
    case_id: Name
    tenant: Name
    population: Population
    cases: dict[Name, Annotated[list[Name], Field(min_length=1)]]


class Evidence(Enrollment):
    kind: Literal["audited"]
    family: Name
    start: AwareDatetime
    end: AwareDatetime
    declarations: dict[str, Intent]
    routines: dict[str, str]
    launches: list[Launch]
    annotations: list[Annotation]
    expectations: list[Expectation]
    effects: list[Effect]
    source_hashes: dict[str, Digest]
    records: dict[str, dict]
    attempts: list[Attempt]


def indexed(rows, key):
    values = {getattr(row, key): row for row in rows}
    if len(values) != len(rows):
        raise ValueError(f"Duplicate {key} in capture")
    return values


def opaque(*parts):
    return sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def terminal(group, family, expectations, routine):
    if routine:
        return expectations
    if family == "inventory_archive":
        # The archive recipe culminates in the audited process-linked file creation.
        has_file = any(
            e.id == f"{group}-3-file" and (e.source, e.event_id) == ("sysmon", 11)
            for e in expectations
        )
        return expectations if has_file else []
    if family == "c2":
        return [e for e in expectations if (e.source, e.event_id) == ("zeek", "conn")]
    endings = {
        "credential_access": {"access": ("sysmon", 10)},
        "remote_access": {"2": ("sysmon", 1)},
        "persistence": {"task": ("security", 4698), "service": ("security", 4697)},
    }.get(family, {})
    expected = {f"{group}-{key}": pair for key, pair in endings.items()}
    selected = [e for e in expectations if expected.get(e.id) == (e.source, e.event_id)]
    return selected if len(selected) == len(expected) else []


def connection_outcome(records, launch):
    count = launch.attributes.get("attempt_count")
    action = launch.attributes.get("action")
    if type(count) is not int or count != len(records) or not records:
        return "unresolved"
    states = {row["data"].get("conn_state") for row in records}
    sizes = [row["data"].get("resp_bytes") for row in records]
    if (
        action == "allow"
        and states == {"SF"}
        and all(str(size).isdigit() and int(size) > 0 for size in sizes)
    ):
        return "effect"
    if (
        action == "deny"
        and states <= {"REJ", "S0"}
        and all(size in (None, "-", "", "0", 0) for size in sizes)
    ):
        return "blocked"
    return "unresolved"


def authored(capture):
    launches = indexed(capture.launches, "record_id")
    annotations = indexed(capture.annotations, "record_id")
    by_authored = defaultdict(list)
    for key, annotation in annotations.items():
        if key in launches and annotation.authored_record_id is not None:
            by_authored[annotation.authored_record_id].append(launches[key])
    indexed(capture.expectations, "id")
    effects = indexed(capture.effects, "expectation_id")
    groups = defaultdict(list)
    for expectation in capture.expectations:
        step = expectation.authored_event_id.split("#")[0]
        group = step.partition("-")[0] if step.startswith("w") else step
        groups[group].append(expectation)
    usage = Counter(
        ref.evidence_id
        for effect in effects.values()
        if effect.status == "observed"
        for ref in effect.evidence
    )
    for group, expectations in groups.items():
        family = capture.routines.get(group, capture.family)
        terminal_steps = terminal(
            group, family, expectations, group in capture.routines
        )
        actions = [
            event for e in expectations for event in by_authored[e.authored_event_id]
        ]
        if not actions:
            continue
        declared = {
            capture.declarations.get(e.authored_event_id, "unknown")
            for e in expectations
        }
        refs = []
        labels = set()
        network = defaultdict(list)
        for step in terminal_steps:
            effect = effects.get(step.id)
            if (
                effect is None
                or effect.status != "observed"
                or len(effect.evidence) != 1
            ):
                continue
            ref = effect.evidence[0]
            if len(effect.truth_record_ids) != 1 or usage[ref.evidence_id] != 1:
                continue
            record = capture.records.get(ref.evidence_id)
            if (
                record is None
                or ref.evidence_id != f"{ref.native_file}#{ref.native_record_id}"
                or capture.source_hashes.get(ref.native_file) != ref.native_file_sha256
                or record["time"] != ref.source_time
                or (record["source"], record["event_id"])
                != (step.source, step.event_id)
            ):
                raise ValueError(
                    "Audit reference does not match its native source occurrence"
                )
            rendered_id = effect.truth_record_ids[0]
            event = launches.get(rendered_id)
            annotation = annotations.get(rendered_id)
            if (
                event is None
                or not event.emitted
                or annotation is None
                or not annotation.emitted
                or annotation.authored_record_id != step.authored_event_id
                or len(by_authored[step.authored_event_id]) != 1
            ):
                continue
            labels.add(annotation.authored_intent)
            refs.append(ref.evidence_id)
            network[event.record_id].append(record)
        outcome = "unresolved"
        if (
            terminal_steps
            and len(refs) == len(terminal_steps)
            and labels == declared
            and len(labels) == 1
        ):
            states = {"effect"}
            if family == "c2":
                states = {
                    connection_outcome(records, launches[key])
                    for key, records in network.items()
                }
            if states == {"effect"} and labels == {"benign"}:
                outcome = "authorized"
            elif states == {"effect"} and labels == {"malicious"}:
                outcome = "unauthorized_effect"
            elif states == {"blocked"} and labels == {"malicious"}:
                outcome = "unauthorized_blocked"
        yield (
            opaque("authored", capture.case_id, group),
            family,
            min(e.time for e in actions),
            outcome,
            refs,
        )


def routine(capture, policy: Policy):
    witnesses = [w for attempt in capture.attempts for w in attempt.witnesses]
    links = attribution(witnesses, capture.records)
    offset = 0
    for index, attempt in enumerate(capture.attempts):
        grant = policy.permits(attempt.source_role, attempt.target_role, attempt.rights)
        if grant != attempt.grant:
            raise ValueError("Observed routine grant differs from the frozen policy")
        refs = [
            links[i]
            for i in range(offset, offset + len(attempt.witnesses))
            if i in links
        ]
        offset += len(attempt.witnesses)
        if not capture.start <= attempt.started <= capture.end:
            continue
        witnessed = attempt.emitted and len(attempt.witnesses) == len(refs) == 1
        if witnessed:
            w = attempt.witnesses[0]
            launch_host = attempt.host.casefold()
            observed_host = w.host.casefold()
            if launch_host not in {observed_host, observed_host.partition(".")[0]} or (
                attempt.source_pid,
                attempt.target_pid,
                int(attempt.rights, 0),
            ) != (w.source_pid, w.target_pid, int(w.rights, 0)):
                raise ValueError(
                    "Dispatched source witness differs from the selected launch"
                )
        outcome = "authorized" if witnessed and grant else "unresolved"
        yield (
            opaque("baseline", capture.case_id, index),
            "baseline_process_access",
            attempt.started,
            outcome,
            refs,
        )


def grade(capture, policy):
    if capture.end <= capture.start:
        raise ValueError("Capture has an invalid collection window")
    registry = {}
    owners = defaultdict(list)
    for workflow, family, started, outcome, refs in (
        *authored(capture),
        *routine(capture, policy),
    ):
        if workflow in registry:
            raise ValueError("Duplicate workflow identity")
        registry[workflow] = {
            "id": workflow,
            "family": family,
            "started_at": started.isoformat(),
            "tenant": capture.tenant,
            "population": capture.population,
            "outcome": outcome,
        }
        for ref in refs:
            owners[ref].append(workflow)
    for ids in owners.values():
        if len(ids) > 1:
            for workflow in ids:
                registry[workflow]["outcome"] = "unresolved"
    unique = {ref: ids[0] for ref, ids in owners.items() if len(ids) == 1}
    outcomes = []
    for case_id, members in capture.cases.items():
        if len(members) != len(set(members)) or any(
            ref not in capture.records for ref in members
        ):
            raise ValueError(
                "Case membership contains duplicate or absent native occurrences"
            )
        ids = sorted({unique[m] for m in members if m in unique})
        states = {registry[i]["outcome"] for i in ids}
        unresolved = any(m not in unique for m in members) or "unresolved" in states
        disposition = "Unknown"
        if "unauthorized_effect" in states:
            disposition = "TruePositive"
        elif not unresolved and states == {"authorized"}:
            disposition = "BenignPositive"
        outcomes.append(
            {
                "id": case_id,
                "grade": disposition,
                "workflow_ids": ids,
                "unresolved_members": unresolved,
            }
        )
    return outcomes, list(registry.values())
