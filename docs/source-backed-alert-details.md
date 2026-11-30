# Source-backed alert details

When Detectr matches a Sysmon process-access rule, Lookout can show the caller image, target image and granted access mask from the original Event 10. The analyst can identify the source file by SHA-256, find the Windows EventRecordID in that file, and check the original occurrence time. For access to LSASS, the next investigation step is to check whether the caller was authorized at that time. An observed handle open alone leaves credential use and authorization unknown.

The finding retains its rule identity, source occurrence and receipt. The observation has its own release time in Lookout. Missing source fields stay unknown. Preparing or viewing these details requires no Kumo score, checkpoint, training data or analyst verdict.

## Export enrolled findings

Use Python 3.12, uv, the registered Detectr executable and a sealed public capture bundle. Obtain the expected SHA-256 of `seal.json` independently of the bundle. Choose a private run directory and run the exporter from the repository root.

```sh
uv run --locked --no-env-file python scripts/export_detectr_observations.py \
  --public "$capture/public" --seal-sha256 "$expected_seal_sha256" \
  --detectr "$detectr_binary" --output "$run/observations.ndjson"
```

The exporter checks the capture producer’s enrollment and per-capture files.

| Input | Evidence checked |
| --- | --- |
| `seal.json` and `evidence.ndjson` | The seal pins the Detectr binary, Sysmon rule package (`detector_pins.lsass_package` in this capture format) and every consumed file. Each enrolled Sysmon member identifies its capture, tenant, rule, alert, native source locator, source digest and finding binding. |
| `receipts/<capture>.json` and `sources/<capture>/data/<host>/windows_event_sysmon.xml` | The capture inventory must bind the exact file. The exporter checks the Sysmon provider, event code, record ID, UTC observation time and native fields. |
| `detector/<capture>/{batch,receipt,findings}-<offset>.json` | Detectr must reproduce the complete retained publication array byte for byte. Tenant, publication, candidate, matcher input, occurrence, timestamp and receipt must agree. |

The current capture adapter uses the SHA-256 of the source-relative filename, `#` and the native record number as the Detectr source event ID. Windows EventRecordID is an unsigned 64-bit integer carried as a decimal string. It identifies a record within the referenced file. Enrollment limits the data released to alert readers. For example, the adapter omits call traces, source users and the surrounding XML. A correlation-only network member is counted separately. Any verification failure aborts the export. Successful output is created atomically at a new path.

## Import into Lookout

Apply the maintained Lookout store migrations through `0009` and deliver the original Detectr findings first. Enroll a separate PostgreSQL login for the intended tenant in `lookout.detectr_observation_publisher(tenant,publisher)`, with schema usage, permission to create temporary tables and EXECUTE on `lookout.project_detectr_observation(text,text,text)`. Supply the delivery tenant from trusted routing configuration. The login must connect as the enrolled session user. Use the normal private PostgreSQL connection configuration.

```sh
psql -X --single-transaction -v ON_ERROR_STOP=1 -v delivery_tenant="$tenant" \
  -f scripts/import_detectr_observations.sql < "$run/observations.ndjson"
```

The store verifies the finding binding and active tenant before making the observation visible through the normal alert and investigation reads. An exact retry is idempotent. Conflicting bytes for an existing observation fail the transaction. Preserve the original delivery bytes for retries, including earlier payloads without a Windows record ID. A finding with no accepted observation still opens normally.

## Verification

Promotion replay in the named Jujutsu workspace `promote-source-alert-details` used Kumo Cyber base `cd3ad5ed` and Lookout base `eb837355`. The independently sealed cold-office source bundle had SHA-256 `cfbdb2868a2be4b9df7e5385c04665b201f0bae6ec5b0a7864088b76907cde70`. It contained 125 native Detectr findings. Across the 87 enrolled groups the exporter reproduced 92 Sysmon observations and counted four correlation-only members. All exported facts came from the pinned XML. The comparison used the same enrollment as the verified export, with Windows EventRecordID added for lookup. This is a deterministic source replay; it has no training split or model score.

A disposable PostgreSQL 19 database was upgraded with the 125 findings already present. Through the ordinary Lookout alert reader, all 92 observations matched the pinned XML and the other 33 findings retained their prior view. Concurrent redelivery preserved the facts and release times. Normal case reads and an unauthorized-reader check exercised the same permissions used for investigations.
