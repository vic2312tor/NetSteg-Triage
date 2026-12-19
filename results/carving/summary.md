# NetSteg carving evaluation (RQ1): carving

NetSteg 1.0.4 · 2026-12-19 · seed 2026 · 20 captures, 320 PNGs (140 HTTP download, 20 HTTP upload, 60 SMTP attachment, 40 FTP transfer, 60 SMB2 read). Byte-exact = same SHA-256.

| Condition | Protocol-aware (with carver fallback) | Signature carving only | Segments dropped |
|---|---|---|---|
| capture loss 0% | 100.0% | 56.6% | 0 |
| capture loss 0.1% | 90.0% | 52.2% | 30 |
| capture loss 0.5% | 58.1% | 38.4% | 141 |
| capture loss 1% | 35.9% | 26.6% | 258 |
| capture loss 2% | 18.1% | 12.8% | 512 |
| capture loss 5% | 1.6% | 1.6% | 1370 |
| reordering 5% | 100.0% | 56.6% | 0 |
| reordering 20% | 100.0% | 56.6% | 0 |

## Protocol-aware recovery by protocol

| Condition | HTTP download | HTTP upload | SMTP attachment | FTP transfer | SMB2 read |
|---|---|---|---|---|---|
| loss 0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| loss 0.1% | 91.4% | 80.0% | 83.3% | 95.0% | 93.3% |
| loss 0.5% | 66.4% | 50.0% | 45.0% | 72.5% | 45.0% |
| loss 1% | 45.0% | 40.0% | 13.3% | 52.5% | 25.0% |
| loss 2% | 18.6% | 10.0% | 8.3% | 37.5% | 16.7% |
| loss 5% | 2.1% | 0.0% | 0.0% | 5.0% | 0.0% |
| reorder 5% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| reorder 20% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
