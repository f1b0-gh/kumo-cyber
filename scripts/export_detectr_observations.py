"""Export verified Sysmon process-access observations for existing Lookout findings."""

import argparse
import json
import os
import re
import subprocess
from datetime import datetime
from hashlib import file_digest, sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal
from xml.etree import ElementTree as ET

from pydantic import BaseModel, ConfigDict, Field

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
MIB = 1024**2
MAX_ROWS = 4096
MAX_MEMBERS = 16384
SOURCE_FIELDS = {
    "SourceImage": "caller_image",
    "TargetImage": "target_image",
    "GrantedAccess": "granted_access",
}


class Binding(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)
    publication_id: Digest
    candidate_id: Digest
    receipt_sha256: Digest
    source_event_id: Digest
    observed_at: str = Field(max_length=64)


class Member(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)
    kind: Literal["windows.sysmon.10", "zeek.conn"]
    publication: Binding | None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def objects(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON key")
    return result


def load(data):
    return json.loads(data, object_pairs_hook=objects)


def pinned(path, pin, limit):
    require(
        path.is_file() and path.stat().st_size <= limit,
        "Missing or oversized public artifact",
    )
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    require(
        len(data) <= limit and sha256(data).hexdigest() == pin,
        "Public artifact digest differs",
    )
    return data


class PublicFiles:
    def __init__(self, root, seal_pin):
        self.root = root.resolve(strict=True)
        self.bytes_read = 0
        seal_path = self.root / "seal.json"
        require(not seal_path.is_symlink(), "Unexpected seal symlink")
        seal = load(pinned(seal_path, seal_pin, MIB))
        self.pins = seal["files"]
        self.binary_pin = seal["detector_pins"]["detectr"]
        self.package_pin = seal["detector_pins"]["lsass_package"]
        require(
            isinstance(self.pins, dict) and len(self.pins) <= 4096,
            "Invalid public inventory",
        )

    def read(self, name, limit=8 * MIB):
        path = self.root / name
        require(
            path.is_relative_to(self.root)
            and path.resolve() == path
            and name in self.pins,
            "Unsealed or unsafe public path",
        )
        data = pinned(path, self.pins[name], limit)
        self.bytes_read += len(data)
        require(self.bytes_read <= 128 * MIB, "Total public read budget exceeded")
        return data


def capture_findings(files, capture, binary, work):
    pattern = re.compile(rf"detector/{capture}/findings-([0-9]+)\.json")
    offsets = sorted(m[1] for name in files.pins if (m := pattern.fullmatch(name)))
    require(0 < len(offsets) <= 32, "Missing or oversized detector inventory")
    result = {}
    for offset in offsets:
        base = f"detector/{capture}/"
        batch = work / "batch.json"
        receipt = work / "receipt.json"
        raw_batch = files.read(base + f"batch-{offset}.json")
        batch.write_bytes(raw_batch)
        raw_receipt = files.read(base + f"receipt-{offset}.json")
        receipt.write_bytes(raw_receipt)
        finding_bytes = files.read(base + f"findings-{offset}.json")
        actual = subprocess.run(
            [
                binary,
                "finding-publications",
                receipt,
                sha256(raw_receipt).hexdigest(),
                batch,
            ],
            check=True,
            capture_output=True,
            timeout=30,
            env={},
        ).stdout
        require(
            actual == finding_bytes, "Detectr replay and sealed publications differ"
        )
        package = load(raw_receipt)["package_sha256"]
        require(
            package == files.package_pin, "Receipt differs from registered rule package"
        )
        native_events = {row["id"]: row for row in load(raw_batch)["events"]}
        for finding in load(actual):
            key = finding["publication_id"]
            require(
                key not in result and len(result) < MAX_MEMBERS,
                "Duplicate finding or detector budget exceeded",
            )
            event = native_events[finding["source_event_id"]]
            result[key] = finding, finding["event"]["rule"]["id"] + "@" + package, event
    return result


def source_text(value):
    if value is None or value == "-" or isinstance(value, str) and not value.strip():
        return None
    require(
        isinstance(value, str)
        and len(value.encode()) <= 512
        and all(ord(c) >= 32 and not 127 <= ord(c) <= 159 for c in value),
        "Invalid native image or access text",
    )
    return value


def xml_records(raw):
    text = raw.decode("utf-8")
    require(
        "<!DOCTYPE" not in text and "<!ENTITY" not in text,
        "Unsupported XML declaration",
    )
    root = ET.fromstring(text)
    require(root.tag == "Events" and len(root) <= 32768, "Unexpected XML container")
    records = {}
    for event in root:
        if event.tag != NS + "Event":
            raise ValueError("Unexpected XML record")
        (system,) = event.findall(NS + "System")
        (event_id,) = system.findall(NS + "EventID")
        if event_id.text != "10":
            continue
        (provider,) = system.findall(NS + "Provider")
        require(
            provider.get("Name") == "Microsoft-Windows-Sysmon",
            "Unexpected XML provider",
        )
        (record_id,) = system.findall(NS + "EventRecordID")
        identity = record_id.text or ""
        (when,) = system.findall(NS + "TimeCreated")
        require(
            re.fullmatch(r"0|[1-9][0-9]{0,19}", identity)
            and int(identity) <= 2**64 - 1
            and identity not in records
            and when.get("SystemTime"),
            "Invalid native occurrence",
        )
        facts = {}
        seen = set()
        for data in event.findall(NS + "EventData/" + NS + "Data"):
            key = SOURCE_FIELDS.get(data.get("Name"))
            if key is None:
                continue
            require(key not in seen, "Duplicate native observation field")
            seen.add(key)
            value = source_text(data.text)
            if value is not None:
                if key == "granted_access":
                    require(
                        re.fullmatch(r"0x[0-9A-Fa-f]{1,8}", value),
                        "Invalid access mask",
                    )
                facts[key] = value
        records[identity] = when.get("SystemTime"), facts
    return records


def utc_parts(value):
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?:Z|\+00:00)", value
    )
    require(match, "Invalid UTC source instant")
    return datetime.fromisoformat(match[1]), int((match[2] or "").ljust(9, "0"))


def observation(row, member, binding, findings, inventory, records, files):
    capture = row["capture"]
    native = member["native_id"]
    name, record = native.rsplit("#", 1)
    require(
        re.fullmatch(r"data/[A-Za-z0-9_.-]{1,128}/windows_event_sysmon\.xml", name)
        and re.fullmatch(r"0|[1-9][0-9]{0,19}", record),
        "Invalid native source locator",
    )
    source_pin = member["source_file_sha256"]
    require(inventory.get(name) == source_pin, "Capture does not bind native source")
    require(
        sha256(native.encode()).hexdigest() == binding.source_event_id,
        "Native identity differs from publication",
    )
    finding, rule, event = findings.get(binding.publication_id, ({}, None, None))
    require(
        finding.get("tenant") == row["tenant"]
        and rule == row["rule"]
        and all(
            finding.get(key) == value for key, value in binding.model_dump().items()
        ),
        "Finding binding differs",
    )
    alert_key = json.dumps(
        [capture, name, record, rule], separators=(",", ":")
    ).encode()
    require(
        sha256(alert_key).hexdigest() == member["alert_id"], "Alert occurrence differs"
    )
    if name not in records:
        raw = files.read(f"sources/{capture}/{name}", 8 * MIB)
        require(
            sha256(raw).hexdigest() == source_pin,
            "Capture and public source digests differ",
        )
        records[name] = xml_records(raw)
    require(record in records[name], "Missing native record")
    clock, facts = records[name][record]
    require(
        utc_parts(clock) == utc_parts(binding.observed_at),
        "Native and published clocks differ",
    )
    require(
        event["logsource"].get("product") == "windows"
        and event["logsource"].get("category") == "process_access"
        and source_text(event["fields"].get("TargetImage")) == facts.get("target_image")
        and all(
            source_text(event["fields"][field]) == facts.get(key)
            for field, key in SOURCE_FIELDS.items()
            if field in event["fields"]
        )
        and "detectr.timestamp_ns" in event["fields"],
        "Native record differs from the matcher input",
    )
    payload = {
        "format": "lookout.source-observation/1",
        "tenant": row["tenant"],
        "publication_id": binding.publication_id,
        "receipt_sha256": binding.receipt_sha256,
        "source_event_id": binding.source_event_id,
        "observed_at": binding.observed_at,
        "source_sha256": source_pin,
        "kind": "windows.sysmon.10",
        "event_record_id": record,
        **facts,
    }
    require(len(encode(payload)) <= 4096, "Oversized Lookout observation")
    return payload


def encode(row):
    return json.dumps(
        row, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def project(root, seal_pin, binary):
    files = PublicFiles(root, seal_pin)
    binary = binary.resolve(strict=True)
    with binary.open("rb") as stream:
        require(
            file_digest(stream, "sha256").hexdigest() == files.binary_pin,
            "Unregistered Detectr binary",
        )
    lines = files.read("evidence.ndjson").splitlines()
    require(len(lines) <= MAX_ROWS, "Too many enrolled cases")
    captures = {}
    total = 0
    for line in lines:
        row = load(line)
        require(re.fullmatch(r"[a-f0-9]{64}", row["capture"]), "Invalid capture digest")
        require(isinstance(row["members"], list) and row["members"], "Empty case")
        total += len(row["members"])
        require(total <= MAX_MEMBERS, "Member budget exceeded")
        captures.setdefault(row["capture"], []).append(row)
    require(len(captures) <= 64, "Capture budget exceeded")
    output = {}
    skipped = 0
    with TemporaryDirectory() as temp:
        for capture, rows in captures.items():
            findings = None
            records = {}
            for row in rows:
                for member in row["members"]:
                    value = Member.model_validate(member)
                    if value.kind == "zeek.conn":
                        require(
                            value.publication is None,
                            "Unsupported source kind for a materialized publication",
                        )
                        skipped += 1
                        continue
                    require(
                        value.publication is not None,
                        "Sysmon member lacks its publication",
                    )
                    if findings is None:
                        findings = capture_findings(files, capture, binary, Path(temp))
                        window = load(files.read(f"receipts/{capture}.json"))["window"]
                        require(
                            window["capture"] == capture,
                            "Capture manifest identity differs",
                        )
                    payload = observation(
                        row,
                        member,
                        value.publication,
                        findings,
                        window["public_files"],
                        records,
                        files,
                    )
                    key = value.publication.publication_id
                    require(key not in output, "Duplicate enrolled finding")
                    output[key] = payload
    return [output[k] for k in sorted(output)], skipped


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--public", required=True, type=Path)
    cli.add_argument("--seal-sha256", required=True)
    cli.add_argument("--detectr", required=True, type=Path)
    cli.add_argument("--output", required=True, type=Path)
    args = cli.parse_args()
    os.umask(0o077)
    rows, skipped = project(args.public, args.seal_sha256, args.detectr)
    with TemporaryDirectory(dir=args.output.parent) as stage:
        ready = Path(stage) / "observations.ndjson"
        with ready.open("xb") as out:
            out.writelines(encode(row) + b"\n" for row in rows)
        os.link(ready, args.output)
    print(
        f"{len(rows)} source observations; {skipped} correlation-only occurrences skipped"
    )
