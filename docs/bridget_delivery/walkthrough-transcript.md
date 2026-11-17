# NetSteg-Triage | Bridget QA walkthrough

- Actual run of version 0.10.0 on Windows / Python 3.14.
- A captioned results walkthrough, not a live screen recording.
- Generated demonstration traffic; no real incident evidence.

# 1. Recover images from network traffic

- HTTP, SMTP, FTP and SMB transfers in the project demo.
- 16 expected images; 16 recovered.
- Each artifact retains capture provenance and SHA-256 hashes.

# 2. Rank the evidence

- Five layers ran: structural, chi-square, RS, SPA and ML.
- 7 High, 1 Medium, 8 Low.
- 8 of 9 hidden-data images flagged; 0 of 7 clean images flagged.

# 3. Examine the first result

- Rank #1: scan_0007.png over FTP
- Suspicion: 0.9863; layers: chi_square, rs, spa
- An investigation lead, not proof of malicious intent.

# 4. Be explicit about limits

- One hidden-data image was not flagged.
- Small generated demo results are not general accuracy claims.
- Independent research evaluation is separate from this walkthrough.

# 5. Measure extraction performance

- Separate 100.104 MB controlled HTTP/SMTP capture.
- 441 generated PNGs recovered with matching SHA-256 hashes.
- Five runs: median 6.34 seconds per 100 MB.
- Warm cache; extraction only, excluding detection and scoring.

# 6. Review the deliverables

- HTML/CSV report, run log and machine-readable results included.
- Benchmark method, raw timings and reproduction script included.
- Team review and course submission requirements remain external gates.