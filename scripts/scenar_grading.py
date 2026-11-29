"""Grade sealed case membership from a private Scenar capture and audit export."""

import argparse
import json
from hashlib import file_digest, sha256
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, ValidationError
from review_json import parse
from scenar_observer import Attempt, Contract, Policy, private_parent, private_stream
from scenar_witness import Digest, Enrollment, Evidence, grade


class Sidecar(Contract):
    path: str
    sha256: Digest


class Native(Enrollment):
    kind: Literal["native"]
    dataset: str
    manifest_sha256: Digest
    observer: Sidecar | None


class Export(Contract):
    format: Literal["scenar-grading/1"]
    policy: Policy
    captures: list[Annotated[Evidence | Native, Field(discriminator="kind")]]


def read(path):
    return parse(path.read_bytes())


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def raw_capture(entry, base):
    from datetime import timedelta

    from scenar.datasets.audit import AuditReport, _zeek_records
    from scenar.datasets.matrix import CaseResult, load_dataset
    from scenar.evaluation.audit import read_records
    from scenar.io import files, safe_path
    from scenar.replay import verify_bundle

    root = base / entry.dataset
    if digest(root / "manifest.json") != entry.manifest_sha256:
        raise ValueError("Dataset manifest differs from its frozen digest")
    manifest = verify_bundle(root)
    plan = load_dataset(root)
    cases = [case for case in plan.cases if case.id == entry.case_id]
    captures = [cap for cap in manifest.captures if cap.id == entry.case_id]
    if len(cases) != 1 or len(captures) != 1:
        raise ValueError("Expected exactly one matching plan case and native capture")
    case, cap = cases[0], captures[0]
    verdict = CaseResult.model_validate_json(
        (root / "reports/attempts" / f"{case.id}.json").read_bytes()
    )
    if (
        not cap.qualified
        or verdict.id != cap.id
        or not verdict.eligible
        or not verdict.generated
        or verdict.backend_passed is not True
        or not verdict.native_passed
        or verdict.error is not None
    ):
        raise ValueError("Grading requires a qualified native capture")
    public = safe_path(root, f"public/{cap.source_sha256}")
    win, xml_files = read_records(public)
    net, net_files = _zeek_records(public)
    hashes = xml_files | net_files
    audit = AuditReport.model_validate_json(
        (root / "reports/audits" / f"{case.id}.json").read_bytes()
    )
    if (
        not audit.passed
        or not hashes
        or hashes != audit.source_hashes
        or files(public) != hashes
    ):
        raise ValueError("Audit differs from the qualified native source inventory")
    records = {r["id"]: r for r in [*win, *net]}
    if len(records) != len(win) + len(net):
        raise ValueError("Duplicate native record identity")
    private = root / "private/attempts" / case.id / "private"
    ground_truth = private / "native/GROUND_TRUTH.json"
    overlay = read(private / "scenar-ground-truth.json")
    if (
        overlay["mode"] != "intent-aware"
        or digest(ground_truth) != audit.truth_sha256
        or overlay["source_sha256"] != audit.truth_sha256
    ):
        raise ValueError(
            "Private intent overlay or audit is unbound to executed ground truth"
        )
    scenario = read(safe_path(root, case.scenario))
    metadata = read(root / "private/cases" / case.id / "metadata.json")
    attempts = []
    if entry.observer is not None:
        payload = (base / entry.observer.path).read_bytes()
        if sha256(payload).hexdigest() != entry.observer.sha256:
            raise ValueError("Observer sidecar differs from its frozen digest")
        attempts = [Attempt.model_validate_json(line) for line in payload.splitlines()]
    return Evidence(
        **entry.model_dump(include=set(Enrollment.model_fields)),
        kind="audited",
        family=case.family,
        start=plan.spec.start,
        end=plan.spec.start + timedelta(minutes=plan.spec.duration_minutes),
        declarations={
            k: v["intent"] for k, v in scenario["ground_truth"]["labels"].items()
        },
        routines={
            r["authored_event_id"].split("#")[0]: r["kind"]
            for r in metadata["routines"]
        },
        launches=read(ground_truth)["events"],
        annotations=overlay["events"],
        expectations=read(safe_path(root, case.expectations)),
        effects=[e.model_dump() for e in audit.effects],
        source_hashes=hashes,
        records=records,
        attempts=attempts,
    )


def release(source, destination, expected_sha256=None):
    private_parent(destination, restricted=False)
    if destination.is_symlink() or destination.exists():
        raise FileExistsError("Choose a new private release directory")
    payload = source.read_bytes()
    if expected_sha256 is not None and sha256(payload).hexdigest() != expected_sha256:
        raise ValueError("Export digest differs from frozen enrollment")
    # Membership keys must be unique. JSON-mode validation also enforces the
    # wire types of ISO datetimes in the strict capture and observer schemas.
    parse(payload)
    export = Export.model_validate_json(payload)
    outcomes, registry = [], []
    for entry in export.captures:
        capture = (
            raw_capture(entry, source.parent) if isinstance(entry, Native) else entry
        )
        cases, workflows = grade(capture, export.policy)
        outcomes.extend(cases)
        registry.extend(workflows)
    for rows in (outcomes, registry):
        if len({row["id"] for row in rows}) != len(rows):
            raise ValueError("Duplicate identity across captures")
    destination.mkdir(mode=0o700)
    published = []
    try:
        for name, rows in (
            ("workflow-registry", registry),
            ("case-outcomes", outcomes),
        ):
            path = destination / f"{name}.ndjson"
            with private_stream(path) as stream:
                published.append(path)
                for row in rows:
                    stream.write(json.dumps(row, separators=(",", ":")) + "\n")
    except BaseException:
        for path in published:
            path.unlink()
        destination.rmdir()
        raise


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("export", type=Path)
    cli.add_argument("destination", type=Path)
    cli.add_argument("--export-sha256", help="check a previously sealed export")
    args = cli.parse_args()
    try:
        release(args.export, args.destination, args.export_sha256)
    except ValidationError as exc:
        cli.exit(2, f"Invalid private input ({exc.error_count()} schema errors)\n")
    except ImportError as exc:
        cli.exit(
            2, f"Native adapter requires Scenar and its dependencies ({exc.name})\n"
        )


if __name__ == "__main__":
    main()
