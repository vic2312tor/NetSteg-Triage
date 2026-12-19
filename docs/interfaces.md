# Module interface contracts

Every module reads and writes JSON (or CSV with the same columns). Field names are fixed once signed off at M1; changes need a pull request reviewed by every affected owner.

## 1. Manifest record (WS2 → WS1, WS5)
```json
{
  "image_id": "boss_00042_lsbr_0.20",
  "cover_id": "boss_00042",
  "source": "BOSSbase-1.01",
  "method": "lsb_replacement",
  "payload_bpp": 0.20,
  "seed": 1337,
  "split": "train",
  "label": 1,
  "sha256": "…"
}
```
`method` ∈ `cover`, `lsb_replacement`, `lsb_matching`, `multibit_lsb`, `post_iend`, `private_chunk`, `large_text_chunk`. `label` is 0 for covers, 1 for stego.

## 2. Artifact record (WS1 → WS3, WS4, WS6)
```json
{
  "artifact_id": "A-000137",
  "pcap_sha256": "…",
  "stream_id": 42,
  "protocol": "http",
  "src": "10.0.0.2:80",
  "dst": "10.0.0.3:51522",
  "first_seen": "2026-10-27T14:03:11Z",
  "size_bytes": 262401,
  "width": 512,
  "height": 512,
  "sha256": "…",
  "status": "complete",
  "path": "results/artifacts/A-000137.png"
}
```
`status` ∈ `complete`, `truncated`, `corrupt`.
`protocol` ∈ `http`, `smtp`, `ftp`, `smb`, `tcp` (`tcp` = found by signature carving only). FTP and SMB records also carry `filename` and `direction` (`download` or `upload`).
Every record also carries `stream_gaps`, `stream_conflicts` (overlapping TCP segments in the direction that carried the file whose bytes disagreed), and `overlap_policy` (`"first"`: the first copy to arrive was kept; `"last"`: alternate reassembly emitted since `v1.0.2` when the last-copy-wins bytes form a distinct valid image, linked via `alternate_of`). Above 0 conflicts the receiver may have kept the other copy, so the recovered file may differ from what it got. Within a single triage run, byte-identical copies reuse the first copy's detections while keeping their own artifact record and provenance, linked via `identical_to`.

## 3. Detection result (WS3/WS4 → WS4 scoring)
```json
{
  "artifact_id": "A-000137",
  "layer": "structural",
  "score": 1.0,
  "payload_estimate": null,
  "flags": ["data_after_iend"],
  "explanation": "1,204 bytes found after IEND chunk"
}
```
`layer` ∈ `structural`, `chi_square`, `rs`, `spa`, `ml`.

## 4. Triage record (WS4 → WS6 report, WS5 evaluation)
```json
{
  "artifact_id": "A-000137",
  "rank": 1,
  "suspicion": 0.97,
  "tier": "high",
  "fired_layers": ["structural"],
  "sha256": "…",
  "provenance": {"pcap_sha256": "…", "stream_id": 42, "protocol": "http"}
}
```
The pipeline and `netsteg scan` add `src`, `dst`, `filename`, `stream_conflicts`, `overlap_policy`, `alternate_of` (when applicable), and `identical_to` (for duplicate copies) to `provenance` (TCP-only fields are null for files not extracted from a capture). They never change `suspicion`, `rank` or `tier`. The trailing provenance columns in `report.csv` are `filename`, `overlap_conflicts`, and `identical_to`.
