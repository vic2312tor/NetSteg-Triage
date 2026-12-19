# Final QA evidence — 16 November 2026 (Historical M5 / v0.10.0 snapshot)

> **Historical QA snapshot:** Recorded against baseline `v0.10.0` (`aa0b616`) on 16 November 2026. Later `v1.0.0`–`v1.0.4` releases expanded the test suite, added adversarial security tests and an 85% coverage gate in CI, and completed release tagging.

Baseline: NetSteg-Triage 0.10.0, main aa0b616, synchronized into bridget-intergration-qa through PR #35.

## Verified
- Full suite after correction: **240 passed in 173.70 seconds**, Windows 11, Python 3.14.4.
- Scan-server suite with deterministic audit-order regression assertion: **11 passed in 20.47 seconds**.
- Actual full demo: 16/16 recovered; 8/9 hidden-data images flagged; 0/7 clean images flagged; HTML, CSV and provenance outputs generated.
- Controlled extraction benchmark: 441 exact PNG recoveries from 100,103,953 bytes; five runs; 6.34 s per decimal 100 MB median.
- Captioned results walkthrough: decoded metadata confirms 84 seconds, 1280x720, 2 fps; representative frame visually inspected.

## Issue corrected
The sweep worker set running=False before persisting sweep_done to the audit log. A caller could see completion and read an incomplete audit trail. Completion is now published after the audit event is written. A regression assertion records that running is still True when sweep_done is persisted.

The initial restricted test attempt could not connect to temporary localhost test servers; QA was rerun with local network access. The first unrestricted run found the audit-order race (239 passed, 1 failed); the corrected full run passed.

## Remaining acceptance gates
Hosted checks on the final branch/PR; team acceptance of benchmark scope and captioned video format; review/merge; final course packaging requirements and submission. No new final release tag or course submission is claimed. A final team report/slides evaluation has not been conducted because those submission materials and requirements were not supplied.
