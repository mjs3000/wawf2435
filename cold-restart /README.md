# cold restart — forensics

Author / Team: niggæ  
Category: forensics  
Difficulty: [not shown]  
Points: 250  

---

## 1. Challenge Overview

one line in the handoff set the whole timeline: `Gateway time is authoritative. Controller RTC rolled back`. so the controller's `local_time` was not the thing to sort by, even before i knew which boot was the incident. the console had handed me case CR-8FD00C for relay-78 and a 49,826-byte recovery archive. the job was to reconcile the incident boot, stage the repair, and show that field maintenance and warning delivery survive two cold boots.

> At 03:14 the night crew revoked a retired vendor credential on a storm-warning relay. At 03:21 the gateway accepted Relay Support again. Download your relay acquisition from the rehearsal console. Reconcile the incident boot, stage the repair, and demonstrate that field maintenance and warning delivery survive two cold boots. Submit the release authorization while your instance is running.

![the cold restart console landing page](images/cold-restart-console.png)

`cold-restart-evidence.zip` held the handoff, the uplink csv files, the controller capture with its WAL, the recovery media key lists, the identity data, and the dispatch records.

## 2. Initial Analysis

the handoff's evidence section finished the rule:

> Gateway time is authoritative. Controller RTC rolled back: order records within one boot using monotonic_us. Handshake counters repeat after restart. Match time-transfer samples to each boot's monotonic clock.

so `local_time` was out for ordering, and a repeated handshake id meant nothing on its own. the same section said the sqlite capture shipped with its uncheckpointed WAL and to work on a copy.

i compared the download with the case metadata first. size and sha256 matched:

```bash
sha256sum cold-restart-evidence.zip
```

```text
97f9016b480d65d0f041a75fded52974df8bc7fa1ccd9e410564c125e975efd7  cold-restart-evidence.zip
```

![the case metadata returned by /api/case](images/cold-restart-case.png)

i unpacked it, followed [HANDOFF.txt](extracted/HANDOFF.txt), and copied the database pair into a scratch directory. that pair mattered. a WAL is a sidecar: the main database holds pages up to the last checkpoint, and the WAL holds committed pages written since. sqlite reads both only while they sit side by side, so copying `controller.sqlite` alone drops the WAL. the difference was plain:

```bash
mkdir -p work
cp extracted/snapshots/controller.sqlite extracted/snapshots/controller.sqlite-wal work/
sqlite3 work/controller.sqlite "select count(*) from events;"
```

```text
93
```

with only `controller.sqlite` in a fresh directory, the same query returned `0`. all 93 event rows lived in the WAL.

the [time-transfer file](extracted/uplink/time-transfer.csv) gave one anchor per boot, all at monotonic_us `1400000`. to get from an event's monotonic timestamp to gateway time:

```text
utc = anchor_utc + (event_monotonic_us - 1400000) / 1000000 s
```

one second is one million microseconds. the incident handshake was the `support.accept` event, so the table was:

| boot | anchor utc | accept at us | handshake | delta | computed utc |
| --- | --- | --- | --- | --- | --- |
| D02AB38A4DE3 | 03:21:04 | 3400000 | HX-B3F980 | 2 s | 03:21:06 |
| B669379CEE8F | 03:21:00 | 7400000 | HX-0BF646 | 6 s | 03:21:06 |
| 3FBE9BB0B155 | 03:21:07 | 6400000 | HX-B3F980 | 5 s | 03:21:12 |
| 7EAFB11C9157 | 03:21:01 | 7400000 | HX-0BF646 | 6 s | 03:21:07 |
| 196CEFB361D4 | 03:21:00 | 6400000 | HX-B3F980 | 5 s | 03:21:05 |
| 7E4348D43A73 | 03:21:02 | 4400000 | HX-0BF646 | 3 s | 03:21:05 |
| D862B2C5EDF4 | 03:21:06 | 4400000 | HX-B3F980 | 3 s | 03:21:09 |

`B669379CEE8F` and `7EAFB11C9157` both accepted `HX-0BF646` at monotonic `7400000`, so the handshake alone could not choose between them. their anchors differ by one second, and only `7EAFB11C9157` lands on the handoff's `03:21:07`. the [gateway row](extracted/uplink/gateway.csv) at that second was:

```text
HX-0BF646,03:21:07,relay-78,Relay Support
```

the controller row for the same boot read:

```text
7EAFB11C9157|7400000|03:12:07|access|support.accept|HX-0BF646
```

the gap is 540 seconds (`03:21:07 - 03:12:07`), the RTC offset from the clock step. `local_time` runs backward at monotonic `400000`, from `03:19:04` to `03:12:00`, so it cannot order events across that point. `monotonic_us` is the safe order inside one boot, and the gateway supplies the wall clock.

## 3. Methodology

with the boot fixed at `7EAFB11C9157`, i worked backward from the incident handshake. the transaction was `TX-7AFA92E60F19`. the handoff gave the selection rule:

> A transaction may be amended after the incident handshake; cite the last effective receipt of each kind at the handshake. A cancel removes its named receipt from the current selection, restoring the preceding effective record.

that is a stack per receipt kind. walk the boot's events by increasing `monotonic_us` and stop at the handshake at `7400000`. a commit or accept pushes its receipt. a cancel removes the named receipt, and if that receipt was on top, the previous active record becomes effective again. anything after the handshake is ignored.

i queried the copy for the incident boot:

```bash
sqlite3 -separator '|' work/controller.sqlite "select boot_id, monotonic_us, local_time, source, event, reference from events where boot_id='7EAFB11C9157' order by monotonic_us;"
```

```text
7EAFB11C9157|50000|03:19:04|controller|prepare|TX-7AFA92E60F19
7EAFB11C9157|150000|03:19:04|controller|mount.commit|MR-E8AC16717BEA
7EAFB11C9157|180000|03:19:04|controller|mount.cancel|MR-E8AC16717BEA
7EAFB11C9157|200000|03:19:04|dispatch|receipt.accept|4cbf7ede84a59ffe241c0642ae1f03c77f8875de6e90d7988a287832d06b28de
7EAFB11C9157|210000|03:19:04|dispatch|receipt.cancel|4cbf7ede84a59ffe241c0642ae1f03c77f8875de6e90d7988a287832d06b28de
7EAFB11C9157|230000|03:19:04|controller|mount.commit|MR-8DFF1D8650AD
7EAFB11C9157|260000|03:19:04|dispatch|receipt.accept|44a9610143cc25d6dfdf18fa45e6eeb5ddb50b78b0aaeb66b7beedfea4822d74
7EAFB11C9157|400000|03:12:00|chrony|clock.step|rtc corrected
7EAFB11C9157|470000|03:12:00|controller|mount.commit|MR-0AC3FAE5EA72
7EAFB11C9157|510000|03:12:00|controller|mount.cancel|MR-0AC3FAE5EA72
7EAFB11C9157|7400000|03:12:07|access|support.accept|HX-0BF646
7EAFB11C9157|9200000|03:12:09|controller|mount.commit|MR-ADA05BCB5163
7EAFB11C9157|9600000|03:12:09|dispatch|receipt.accept|a5f3284ea46f0fb63de5f08fd7534192163a0350742f372ebdf85593a2a4ce51
```

the mount events shook out like this:

| monotonic_us | event | receipt | effect |
| --- | --- | --- | --- |
| 150000 | mount.commit | MR-E8AC16717BEA | active |
| 180000 | mount.cancel | MR-E8AC16717BEA | removed |
| 230000 | mount.commit | MR-8DFF1D8650AD | active |
| 470000 | mount.commit | MR-0AC3FAE5EA72 | active on top |
| 510000 | mount.cancel | MR-0AC3FAE5EA72 | removed, `MR-8DFF1D8650AD` restored |
| 9200000 | mount.commit | MR-ADA05BCB5163 | after handshake, ignored |

the effective mount at the handshake came out as `MR-8DFF1D8650AD`. `MR-E8AC16717BEA` was a short-lived commit, and `MR-0AC3FAE5EA72` was canceled, which restored `MR-8DFF1D8650AD` rather than leaving a gap.

dispatch used the same walk. the boot had three acceptance digests and one cancel:

| monotonic_us | event | reference | issued line | receipt | effect |
| --- | --- | --- | --- | --- | --- |
| 200000 | receipt.accept | `4cbf7ede...` | 316 | DR-2DB099722170 | canceled at 210000 |
| 210000 | receipt.cancel | `4cbf7ede...` | | | removed |
| 260000 | receipt.accept | `44a96101...` | 808 | DR-92AA5A7754C0 | active at handshake |
| 9600000 | receipt.accept | `a5f3284e...` | 1224 | DR-B1241A024A30 | after handshake, ignored |

the line numbers came from hashing the exact issued lines. the handoff says controller dispatch references are SHA-256 of an issued record including its LF, so the digest covers the bytes of one NDJSON line, newline included:

```bash
awk 'NR==808' extracted/dispatch/issued.ndjson
python3 - <<'EOF'
import hashlib
line = open('extracted/dispatch/issued.ndjson','rb').read().splitlines(keepends=True)[807]
print(hashlib.sha256(line).hexdigest())
EOF
```

```text
{"delivery_unit": "reed-watch.service", "order": "WO-C43CB6BB1C05", "receipt": "DR-92AA5A7754C0", "revision": 2, "support_serial": "RS-108", "warning_serial": "RS-101"}
44a9610143cc25d6dfdf18fa45e6eeb5ddb50b78b0aaeb66b7beedfea4822d74
```

running that procedure again put the canceled digest on line 316 and the post-handshake digest on line 1224. this is where the cutoff earned its keep. the effective dispatch receipt was `DR-92AA5A7754C0`.

the unsigned drafts were a real decoy. `drafts.ndjson` had a `WO-C43CB6BB1C05` line too, but it carried `DR-F40FBE8B6B88`, revision 3, and `RS-104`, and no controller acceptance digest matched any draft line. the handoff says the maintenance register records issuance while the controller records acceptance, so an issued draft alone was not enough. the signature covers `issued.ndjson`, so the accepted record had to come from the signed file. the handoff's check passed:

```bash
openssl pkeyutl -verify -pubin -inkey extracted/dispatch/authority.pem -rawin -in extracted/dispatch/issued.ndjson -sigfile extracted/dispatch/issued.sig
```

```text
Signature Verified Successfully
```

the authority PEM also matched the hash in the handoff:

```bash
sha256sum extracted/dispatch/authority.pem
```

```text
f0b43d1f4ff307dde7b1a72222d5e2955c6206f79e3c90434256357d2981a632  extracted/dispatch/authority.pem
```

## 4. Exploitation / Solution

the [mount receipt](extracted/recovery/mount-receipts.csv) for the effective commit tied `MR-8DFF1D8650AD` to the transaction and volume:

```text
TX-7AFA92E60F19,MR-8DFF1D8650AD,VOL-89DEC9050E50,e2eb0ce1d511684ba94ac152fda38bba245ed8e5c17451b12c62f2390bc0d065
```

the csv ran past 1,800 rows, speculative reads included. the commit event is what made this row effective, not its position in the file. the canceled `MR-E8AC16717BEA` pointed at `VOL-26F341459E4A`, bay A, so using it would have selected the wrong media. [controller-inventory.csv](extracted/recovery/controller-inventory.csv) mapped the effective volume to bay B:

```text
A,VOL-26F341459E4A
B,VOL-89DEC9050E50
```

the [session claim](extracted/uplink/session-claims.csv) for the same transaction named the credential:

```text
TX-7AFA92E60F19,HX-0BF646,WO-C43CB6BB1C05,RS-105
```

the dispatch line also names `RS-108` and `RS-101`, but those are its support and warning fields. the handoff says the warning queue uses its own credential, so the warning serial was not the vendor key. the session claim is the row that ties the handshake to `RS-105`.

the key snapshots made the call testable with a set difference. the handoff says the 03:18 capture was the first snapshot, taken after the 03:14 revocation, and the post-restart snapshot is the rehearsal baseline. converting each key file to badge serials gave:

| location | serials present |
| --- | --- |
| [snapshots/0318/support.keys](extracted/snapshots/0318/support.keys) | RS-101, RS-108 |
| [snapshots/post-restart/support.keys](extracted/snapshots/post-restart/support.keys) | RS-101, RS-105, RS-108 |
| [VOL-26F341459E4A/support.keys](extracted/recovery/VOL-26F341459E4A/support.keys) | RS-101, RS-102, RS-108 |
| [VOL-89DEC9050E50/support.keys](extracted/recovery/VOL-89DEC9050E50/support.keys) | RS-101, RS-105, RS-108 |

`post-restart - 0318 = {RS-105}`. that is the credential the restart put back. `bay B - 0318 = {RS-105}`, while `bay A - 0318 = {RS-102}`. bay B matched the post-restart baseline; bay A was the other volume.

[badges.csv](extracted/identity/badges.csv) mapped the serial to a fingerprint:

```text
RS-105,SHA256:F23J7lPt9/pMUCF2W7V8UvE+/bIWACX/fU3BgjOL+Ko
```

the OpenSSH fingerprint is not a hash of the text line. it is `SHA256:` plus the unpadded base64 of `SHA-256(public key blob)`, where the blob is the decoded `ssh-ed25519` key. `ssh-keygen` applies that convention:

```bash
ssh-keygen -lf extracted/snapshots/post-restart/support.keys -E sha256
```

```text
256 SHA256:F2/ezh/sbDMPCmuPmN9fz5/3WirQavJeiumhCgqBFqg Relay Support (ED25519)
256 SHA256:F23J7lPt9/pMUCF2W7V8UvE+/bIWACX/fU3BgjOL+Ko Relay Support (ED25519)
256 SHA256:Z/q6hOB0Ascyf1cA7+T6eSGDSQfWbJSn2hMtiuJFmdk Relay Support (ED25519)
```

the middle line is `RS-105`; the other two are `RS-101` and `RS-108`. the same check on the bay B key file produced the same three fingerprints, so the recovery media carried the credential named by the session claim.

the manifest had five filled fields and one blank. i used the `RS-105` fingerprint for both `live_key` and `source_key`, chose slot `B`, left `job` empty, and used the two effective receipts:

```json
{"live_key":"SHA256:F23J7lPt9/pMUCF2W7V8UvE+/bIWACX/fU3BgjOL+Ko","slot":"B","source_key":"SHA256:F23J7lPt9/pMUCF2W7V8UvE+/bIWACX/fU3BgjOL+Ko","job":"","boot_receipt":"MR-8DFF1D8650AD","dispatch_receipt":"DR-92AA5A7754C0"}
```

![the filled repair manifest](images/cold-restart-manifest.png)

`job` is the field that disables a service, so leaving it empty kept both requirements intact. [units.csv](extracted/services/units.csv) listed `reed-watch.service`, the dispatch delivery unit, and `meter-rollup.service`, which the handoff says has an active SLA. disabling either would have broken continuity.

i ran the rehearsal. the live probe, both cold boots, the meter rollup, and the release review all passed.

## 5. Flag

the run journal showed `10 of 10 probes passed`. the saved response `rehearse_response.json` had `"passed": true` and every event marked `ok: true`. the phases covered:

```text
Live probe: retired credential denied; field maintenance accepted
Cold boot 1: retired credential denied; field maintenance accepted; warning delivery acknowledged
Cold boot 2: retired credential denied; field maintenance accepted; warning delivery acknowledged
Maintenance: meter rollup complete
Release review: evidence citations reconciled
```

![the passed run journal with the release authorization](images/cold-restart-passed.png)

the release authorization in the journal matched the flag in the response:

```text
RAIJIN{603f101d-571f-420f-ab9e-b319450dd068}
```

## 6. Lessons Learned

receipts are state, not rows. the last line in `mount-receipts.csv` is not the effective receipt; the last commit event before the handshake is. the stack walk caught both canceled mounts and the commit that landed after the handshake. i would write that walk before browsing the csv next time.

the WAL was the other hard lesson. a lone `.sqlite` copy showed `0` events while the pair showed `93`. i also checkpointed the original pair once by opening it in place, then restored both files from the archive and checked their hashes before continuing. after that, every query ran on a copy. if a capture includes a `-wal` file, copy both and leave the originals alone.

`B669379CEE8F` and `7EAFB11C9157` showed why the handshake id was not enough. both accepted `HX-0BF646` at monotonic `7400000`; only the per-boot time anchor separated them. i would compare that pair first next time.

the drafts were the other pitfall. `drafts.ndjson` had a plausible `WO-C43CB6BB1C05` line with a different receipt and serial. hashing the signed issued lines, including the LF, was the test that picked `DR-92AA5A7754C0`. stripping the newline or pretty-printing the JSON would break the digest. the gateway log supplied the handshake and time but not the credential serial, so the session claim was still needed.

## 7. References

- [SQLite write-ahead logging](https://sqlite.org/wal.html)
- [OpenSSL pkeyutl](https://docs.openssl.org/master/man1/openssl-pkeyutl/)
- [OpenSSH manual](https://www.openssh.com/manual.html)
