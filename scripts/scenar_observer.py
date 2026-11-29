"""Run EvidenceForge with a private observer for routine process-access attempts."""

import argparse
import os
import sys
from collections import Counter, defaultdict
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from pydantic import AwareDatetime, BaseModel, ConfigDict


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Grant(Contract):
    source_role: str
    target_role: str
    rights: list[str]


class Policy(Contract):
    grants: list[Grant]

    def permits(self, source, target, rights):
        return any(
            (source, target) == (g.source_role, g.target_role)
            and int(rights, 0) in {int(mask, 0) for mask in g.rights}
            for g in self.grants
        )


class Witness(Contract):
    host: str
    at: str
    source_pid: int
    target_pid: int
    thread: int
    rights: str


class Attempt(Contract):
    host: str
    started: AwareDatetime
    source_role: str
    target_role: str
    source_pid: int
    target_pid: int
    rights: str
    emitted: bool
    grant: bool
    witnesses: list[Witness]


def utc(clock):
    parsed = datetime.fromisoformat(clock)
    return (
        parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    )


def attribution(witnesses, records):
    by_identity = defaultdict(list)
    for occurrence, record in records.items():
        if (record["source"], record["event_id"]) != ("sysmon", 10):
            continue
        data = record["data"]
        identity = (
            record["host"].casefold(),
            int(data["SourceProcessId"]),
            int(data["TargetProcessId"]),
            int(data["SourceThreadId"]),
            int(data["GrantedAccess"], 0),
        )
        by_identity[identity].append((utc(data["UtcTime"]), occurrence))

    candidates = {}
    for i, witness in enumerate(witnesses):
        identity = (
            witness.host.casefold(),
            witness.source_pid,
            witness.target_pid,
            witness.thread,
            int(witness.rights, 0),
        )
        clock = utc(witness.at)
        candidates[i] = [
            occurrence
            for emitted, occurrence in by_identity[identity]
            if abs(emitted - clock) <= timedelta(milliseconds=100)
        ]
    counts = Counter(ref for refs in candidates.values() for ref in refs)
    return {
        i: refs[0]
        for i, refs in candidates.items()
        if len(refs) == 1 and counts[refs[0]] == 1
    }


def private_parent(path, *, restricted):
    parent = path.absolute().parent
    if parent.resolve() != parent or parent.stat().st_uid != os.getuid():
        raise ValueError("Choose an owned, non-symlink parent directory")
    if parent.stat().st_mode & (0o077 if restricted else 0o022):
        raise ValueError("Parent directory permissions allow access by other users")


def private_stream(path):
    private_parent(path, restricted=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(fd, "w", buffering=1, encoding="utf-8")


@dataclass
class Hooks:
    baseline: object
    generator: type
    emitter: type


def observe(hooks, policy, stream, generate):
    """Return the backend result and consume no additional random draws."""
    selected = ContextVar("selected_process_roles", default=None)
    active = ContextVar("process_access_witnesses", default=None)
    pick = hooks.baseline.pick_granted_access
    access = hooks.generator.generate_process_access
    emit_event = hooks.emitter.emit_event

    def select(pattern, rng):
        rights = pick(pattern, rng)
        selected.set((pattern["source_pid_key"], pattern["target_pid_key"], rights))
        return rights

    def execute(generator, *args, **kwargs):
        roles = selected.get()
        if roles is None:
            return access(generator, *args, **kwargs)
        selected.set(None)
        source, target, rights = roles
        if rights != kwargs["granted_access"]:
            raise ValueError("Selected rights differ from dispatched access")
        witnesses = []
        token = active.set(witnesses)
        try:
            emitted = access(generator, *args, **kwargs)
        finally:
            active.reset(token)
        attempt = Attempt(
            host=kwargs["system"].hostname,
            started=kwargs["time"],
            source_role=source,
            target_role=target,
            source_pid=kwargs["source_pid"],
            target_pid=kwargs["target_pid"],
            rights=rights,
            emitted=emitted,
            grant=policy.permits(source, target, rights),
            witnesses=witnesses,
        )
        stream.write(attempt.model_dump_json() + "\n")
        return emitted

    def emit(emitter, event, *args, **kwargs):
        result = emit_event(emitter, event, *args, **kwargs)
        witnesses = active.get()
        if witnesses is not None and event.get("EventID") == 10:
            witnesses.append(
                Witness(
                    host=event["Computer"],
                    at=event["UtcTime"],
                    source_pid=int(event["SourceProcessId"]),
                    target_pid=int(event["TargetProcessId"]),
                    thread=int(event["SourceThreadId"]),
                    rights=event["GrantedAccess"],
                )
            )
        return result

    with ExitStack() as stack:
        stack.enter_context(patch.object(hooks.baseline, "pick_granted_access", select))
        stack.enter_context(
            patch.object(hooks.generator, "generate_process_access", execute)
        )
        stack.enter_context(patch.object(hooks.emitter, "emit_event", emit))
        return generate()


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("policy", type=Path)
    cli.add_argument("sidecar", type=Path)
    cli.add_argument("backend_args", nargs=argparse.REMAINDER)
    args = cli.parse_args()
    if args.backend_args[:1] != ["generate"]:
        cli.error("Pass the EvidenceForge generate command and its arguments")
    from evidenceforge.__main__ import main as generate
    from evidenceforge.generation.activity.generator import ActivityGenerator
    from evidenceforge.generation.emitters.sysmon import SysmonEventEmitter
    from evidenceforge.generation.engine import baseline

    policy = Policy.model_validate_json(args.policy.read_bytes())
    hooks = Hooks(baseline, ActivityGenerator, SysmonEventEmitter)
    with (
        private_stream(args.sidecar) as stream,
        patch.object(sys, "argv", ["eforge", *args.backend_args]),
    ):
        return observe(hooks, policy, stream, generate)


if __name__ == "__main__":
    raise SystemExit(main())
