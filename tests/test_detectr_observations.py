"""Exercise the adapter against actual Detectr publications and small native XML."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from export_detectr_observations import project, xml_records


def wire(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def digest(data):
    return sha256(data).hexdigest()


def fixture(root, detectr, package):
    capture = "a" * 64
    tenant = "test-office"
    source = "data/ws/windows_event_sysmon.xml"
    native = source + "#29"
    clock = "2024-08-12T01:00:00.1234567Z"
    rule = "lsass@" + digest(package.read_bytes())
    xml = rb"""<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>10</EventID><EventRecordID>29</EventRecordID>
<TimeCreated SystemTime="2024-08-12T01:00:00.1234567Z"/></System>
<EventData><Data Name="SourceImage">C:\Apps\observer.exe</Data>
<Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data><Data Name="GrantedAccess">0x1010</Data>
<Data Name="CallTrace">private metadata</Data></EventData></Event></Events>"""
    pins = {}

    def save(name, data):
        dst = root / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        pins[name] = digest(data)
        return dst

    source_sha = digest(xml)
    save(f"sources/{capture}/{source}", xml)
    save(
        f"receipts/{capture}.json",
        wire({"window": {"capture": capture, "public_files": {source: source_sha}}}),
    )
    directory = "detector/" + capture + "/"
    eid = digest(native.encode())
    event = {
        "id": eid,
        "at": 1723424400,
        "logsource": {
            "product": "windows",
            "category": "process_access",
            "service": None,
        },
        "fields": {
            "TargetImage": r"C:\Windows\System32\lsass.exe",
            "detectr.timestamp_ns": 1723424400123456700,
        },
    }
    batch = save(
        directory + "batch-0.json",
        wire(
            {
                "format": "detectr.batch/1",
                "tenant": tenant,
                "evaluated_at": 1723424401,
                "events": [event],
            }
        ),
    )
    receipt = save(
        directory + "receipt-0.json",
        subprocess.check_output([detectr, "match", package, batch]),
    )
    findings = subprocess.check_output(
        [detectr, "finding-publications", receipt, digest(receipt.read_bytes()), batch]
    )
    save(directory + "findings-0.json", findings)
    (finding,) = json.loads(findings)
    binding = {
        k: finding[k]
        for k in (
            "candidate_id",
            "publication_id",
            "source_event_id",
            "receipt_sha256",
            "observed_at",
        )
    }
    member = {
        "alert_id": digest(wire([capture, source, "29", rule])),
        "native_id": native,
        "source_file_sha256": source_sha,
        "kind": "windows.sysmon.10",
        "observed_at": clock,
        "publication": binding,
    }
    row = {
        "id": "case-1",
        "tenant": tenant,
        "capture": capture,
        "rule": rule,
        "members": [member],
    }
    corr = {
        "id": "case-2",
        "tenant": tenant,
        "capture": capture,
        "rule": "recurring-tcp-443@test",
        "members": [{"publication": None, "kind": "zeek.conn"}],
    }
    save("evidence.ndjson", wire(row) + b"\n" + wire(corr) + b"\n")
    seal = wire(
        {
            "files": pins,
            "detector_pins": {
                "detectr": digest(detectr.read_bytes()),
                "lsass_package": digest(package.read_bytes()),
            },
        }
    )
    (root / "seal.json").write_bytes(seal)
    return digest(seal)


@unittest.skipUnless(
    os.getenv("DETECTR_TEST_BINARY") and os.getenv("DETECTR_TEST_PACKAGE"),
    "requires the registered Detectr binary and LSASS package",
)
class Projection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "public"
        self.binary = Path(os.environ["DETECTR_TEST_BINARY"])
        self.pin = fixture(
            self.root, self.binary, Path(os.environ["DETECTR_TEST_PACKAGE"])
        )

    def emit(self):
        return project(self.root, self.pin, self.binary)

    def reseal(self, name, content):
        path = self.root / name
        path.write_bytes(content)
        seal = json.loads((self.root / "seal.json").read_bytes())
        seal["files"][name] = digest(content)
        content = wire(seal)
        (self.root / "seal.json").write_bytes(content)
        self.pin = digest(content)

    def test_projection_reads_only_source_fields(self):
        rows, skipped = self.emit()
        self.assertEqual(skipped, 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["caller_image"], r"C:\Apps\observer.exe")
        self.assertEqual(rows[0]["granted_access"], "0x1010")
        self.assertEqual(rows[0]["event_record_id"], "29")
        self.assertEqual(
            set(rows[0]),
            {
                "format",
                "tenant",
                "publication_id",
                "receipt_sha256",
                "source_event_id",
                "observed_at",
                "source_sha256",
                "kind",
                "event_record_id",
                "caller_image",
                "target_image",
                "granted_access",
            },
        )

    def test_source_drift_is_rejected_under_original_seal(self):
        next(self.root.rglob("*.xml")).write_text("<Events/>")
        with self.assertRaises(ValueError):
            self.emit()

    def test_sha_verified_executable_is_used_with_relative_cli_path(self):
        scratch = Path(self.temp.name)
        (scratch / "detectr").symlink_to(self.binary.resolve())
        tool = (
            Path(__file__).resolve().parents[1]
            / "scripts/export_detectr_observations.py"
        )
        subprocess.run(
            [
                sys.executable,
                tool,
                "--public",
                self.root,
                "--seal-sha256",
                self.pin,
                "--detectr",
                "./detectr",
                "--output",
                "released.ndjson",
            ],
            cwd=scratch,
            capture_output=True,
            check=True,
        )
        self.assertEqual(
            json.loads((scratch / "released.ndjson").read_bytes())["event_record_id"],
            "29",
        )

    def test_receipt_must_belong_to_the_pinned_package(self):
        path = self.root / "seal.json"
        seal = json.loads(path.read_bytes())
        seal["detector_pins"]["lsass_package"] = "0" * 64
        data = wire(seal)
        self.pin = digest(data)
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "package"):
            self.emit()

    def test_publication_and_native_reference_are_checked(self):
        row, corr = map(
            json.loads, (self.root / "evidence.ndjson").read_bytes().splitlines()
        )
        original = row["members"][0]
        for changed in (
            dict(original, native_id="data/ws/windows_event_sysmon.xml#30"),
            dict(
                original,
                publication=original["publication"] | {"candidate_id": "e" * 64},
            ),
            dict(original, source_file_sha256="f" * 64),
            dict(original, native_id="../outside.xml#29"),
            dict(original, publication=None),
        ):
            with self.subTest(changed=changed):
                self.reseal(
                    "evidence.ndjson",
                    wire(row | {"members": [changed]}) + b"\n" + wire(corr) + b"\n",
                )
                with self.assertRaises(ValueError):
                    self.emit()

    def test_empty_actual_publication_array_cannot_certify_a_member(self):
        name = (
            next(self.root.rglob("findings-0.json")).relative_to(self.root).as_posix()
        )
        self.reseal(name, b"[]\n")
        with self.assertRaises(ValueError):
            self.emit()

    def test_resealed_source_with_different_matched_target_is_rejected(self):
        xml = next(self.root.rglob("*.xml"))
        updated = xml.read_bytes().replace(b"lsass.exe", b"different.exe")
        self.reseal(xml.relative_to(self.root).as_posix(), updated)
        manifest = next((self.root / "receipts").iterdir())
        window = json.loads(manifest.read_bytes())
        window["window"]["public_files"]["data/ws/windows_event_sysmon.xml"] = digest(
            updated
        )
        self.reseal(manifest.relative_to(self.root).as_posix(), wire(window))
        row, corr = map(
            json.loads, (self.root / "evidence.ndjson").read_bytes().splitlines()
        )
        row["members"][0]["source_file_sha256"] = digest(updated)
        self.reseal("evidence.ndjson", wire(row) + b"\n" + wire(corr) + b"\n")
        with self.assertRaisesRegex(ValueError, "matcher input"):
            self.emit()


class NativeSource(unittest.TestCase):
    def event(self, record, extra=""):
        return (
            f'<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f'<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>10</EventID>'
            f"<EventRecordID>{record}</EventRecordID>{extra}"
            '<TimeCreated SystemTime="2024-01-01T00:00:00Z"/></System>'
            '<EventData><Data Name="SourceUser">private</Data></EventData></Event></Events>'
        ).encode()

    def test_record_id_must_be_unambiguous_and_native(self):
        for invalid in ("-1", "01", "18446744073709551616", "١"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                xml_records(self.event(invalid))
        with self.assertRaises(ValueError):
            xml_records(self.event("29", "<EventRecordID>30</EventRecordID>"))

    def test_missing_fields_and_maximum_native_id(self):
        record = "18446744073709551615"
        when, fields = xml_records(self.event(record))[record]
        self.assertEqual(when, "2024-01-01T00:00:00Z")
        self.assertEqual(fields, {})

    def test_whitespace_only_fields_are_unknown_and_control_text_is_rejected(self):
        field = b'<Data Name="SourceImage">   </Data>'
        raw = self.event("12").replace(b"<EventData>", b"<EventData>" + field)
        self.assertEqual(xml_records(raw)["12"][1], {})
        with self.assertRaisesRegex(ValueError, "native image"):
            xml_records(raw.replace(b">   </Data>", b">example&#x85;.exe</Data>"))
