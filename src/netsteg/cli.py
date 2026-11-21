"""Command-line entry point (owner: Bridget Tapera; intake/verify by WS1).

Usage:
    netsteg intake capture.pcap [--case lab] [--store evidence]
    netsteg verify evidence/lab/<hash>/intake.json
    netsteg extract capture.pcap --out results/C1 [--manifest m.csv --transfer-log t.csv]
    netsteg triage capture.pcap --out reports/run_001 [--model models/ml_layer.joblib]
                                [--calibration models/calibration.json]
                                [--thresholds models/thresholds.json]
    netsteg unranked capture.pcap --out results/run_001    (artifacts only, no scoring)
    netsteg report scored-records.json --out reports/scored
    netsteg benchmark capture.pcap --repeats 3 --out results/benchmark.json
    netsteg evaluate reports/run_001 --manifest data/stego/manifest.csv
    netsteg calibrate reports/train_run --manifest data/stego/manifest.csv --out models/calibration.json
    netsteg thresholds reports/calib_run --manifest data/stego/manifest.csv --out models/thresholds.json
    netsteg demo [--work demo_run] [--covers DIR] [--fresh]   (end-to-end demo, no download)
    netsteg scan [--model M --thresholds T] [--port 8765]     (drop in your own PNGs/captures)
    netsteg users add|remove|list|reset-mfa [name]            (accounts for netsteg scan)
    netsteg users role NAME admin|analyst                       (only admins may clear the case or sweep folders)
"""
import argparse
import json
import sys

from netsteg import __version__
from netsteg.safe_text import clean


def _intake(args) -> int:
    from netsteg.extraction.intake import IntakeError, intake
    try:
        rec = intake(args.pcap, store=args.store, case=args.case,
                     examiner=args.examiner, expected_sha256=args.expected_sha256)
    except IntakeError as exc:
        print(f"INTAKE REFUSED: {exc}", file=sys.stderr)
        return 2
    cap = rec["capture"]
    check = f"matches {rec['reference_source']}" if rec["hash_verified"] else "no reference hash to compare"
    print(f"Taken into custody: {clean(rec['source_path'], None)}")
    print(f"  SHA-256       {rec['sha256']}  ({check})")
    print(f"  Working copy  {rec['working_copy']}  (read-only)")
    print(f"  Capture       {cap['format']}, {cap['link_type']}, {cap['packets']} packets, "
          f"{cap['first_packet_utc']} to {cap['last_packet_utc']}")
    for note in cap["notes"]:
        print(f"  Note          {clean(note, None)}")
    return 0


def _verify(args) -> int:
    from netsteg.extraction.intake import verify
    res = verify(args.record)
    print(json.dumps(res, indent=2))
    return 0 if res["intact"] else 3


def _extract(args, protocols=("http", "smtp", "ftp", "smb", "carve")) -> int:
    from pathlib import Path

    from netsteg.extraction.artifacts import extract_pngs, match_manifest, score_against_manifest
    recs = extract_pngs(args.pcap, args.out, protocols=protocols)
    by = {k: sum(r["status"] == k for r in recs) for k in ("complete", "truncated", "corrupt")}
    found = {p: sum(r["discovered_by"] == p for r in recs) for p in ("http", "smtp", "ftp", "smb", "carver")}
    # HTTP, SMTP and the carver are always shown; FTP and SMB (Tier 3) only when they found something.
    per = ", ".join(f"{p} {n}" for p, n in found.items() if n or p in ("http", "smtp", "carver"))
    print(f"PNGs recovered: {len(recs)}  ({per}; complete {by['complete']}, truncated {by['truncated']}, "
          f"corrupt {by['corrupt']})")
    print(f"  Artifacts and records in {args.out}/")
    confirmed = sum("carver" in r.get("also_found_by", []) for r in recs)
    fragments = sum("carver-fragment" in r.get("also_found_by", []) for r in recs)
    if "carve" in protocols and (confirmed or fragments):
        print(f"  Carver independently confirmed {confirmed}; saw broken fragments of {fragments} more")
    if args.manifest:
        for p in ("http", "smtp"):
            pool = recs if protocols == ("carve",) else [r for r in recs if r["protocol"] == p]
            sc = score_against_manifest(pool, args.manifest, args.transfer_log, protocol=p)
            rate = sc["exact"] / sc["sent"] if sc["sent"] else 0
            print(f"  {p.upper():5s} byte-exact vs manifest: {sc['exact']}/{sc['sent']} ({rate:.1%})")
            if sc["missed"]:
                print(f"        missed: {', '.join(sc['missed'])}")
            if sc["spurious"] and protocols != ("carve",):
                print(f"        not in manifest: {', '.join(sc['spurious'])}")
        # Tag every recovered artifact with its ground-truth identity (provenance,
        # T-020) and write a run-wide reconciliation next to the artifacts.
        rec = match_manifest(recs, args.manifest, args.transfer_log)
        out = Path(args.out)
        with open(out / "artifacts.jsonl", "w") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
        (out / "reconciliation.json").write_text(json.dumps(rec, indent=2) + "\n")
        print(f"  Manifest match: {rec['recovered']}/{rec['sent']} recovered byte-exact "
              f"({rec['recovery_rate']:.1%}); {len(rec['spurious'])} not in manifest")
    return 0


def _triage(args) -> int:
    from netsteg.pipeline import run_triage
    s = run_triage(args.pcap, args.out, model=args.model, calibration=args.calibration,
                   thresholds=args.thresholds)
    bt = s["by_tier"]
    print(f"Triaged {s['artifacts']} image(s) from {args.pcap}")
    print(f"  Layers run: {', '.join(s['layers_run'])}")
    print(f"  Suspicion tiers: high {bt['high']}, medium {bt['medium']}, low {bt['low']}")
    print(f"  Report: {s['report_html']}  and  {s['report_csv']}")
    for note in s["notes"]:                      # extraction notes quote evidence (stream findings)
        print(f"  Note: {clean(note, None)}")
    return 0


def _unranked(args) -> int:
    from netsteg.workflows import unranked
    return unranked(args.pcap, args.out)


def _report(args) -> int:
    from netsteg.workflows import report
    return report(args.records, args.out)


def _benchmark(args) -> int:
    from netsteg.workflows import benchmark
    return benchmark(args.pcap, args.out, args.repeats)


def _bench(args) -> int:
    from netsteg import bench
    r = bench.run(args.work, args.folder, args.large, args.large_limit, args.out, args.repeats,
                  (args.icons, args.copies))
    print(bench.table(r))
    print(f"Saved {r['path']}")
    return 0


def _thresholds(args) -> int:
    from netsteg.scoring import operating_points as op
    model = op.fit_from_run(args.run_dir, args.manifest, args.fpr, args.split)
    path = op.save(model, args.out)
    print(f"Layer thresholds at {model['target_fpr']:.1%} false positives "
          f"(from {model['fitted_on']['clean_images']} clean images):")
    for layer, spec in model["layers"].items():
        print(f"  {layer:11s} fires above {spec['threshold']:.4f}  (clean median {spec['clean_median']:.4f})")
    for w in model["warnings"]:
        print(f"  Warning: {w}")
    print(f"  Saved: {path}   (use: netsteg triage capture.pcap --thresholds {path})")
    return 0


def _calibrate(args) -> int:
    from netsteg.scoring import calibration as cal
    split = None if args.split == "all" else args.split
    model = cal.fit_from_run(args.run_dir, args.manifest, method=args.method, split=split)
    path = cal.save(model, args.out)
    on = model["fitted_on"]
    print(f"Calibration ({args.method}) fitted on {on['n']} image(s) from split '{on['split']}': "
          f"{on['stego']} stego, {on['cover']} cover")
    probe = cal.apply(model, [0.1, 0.4, 0.7, 0.9])
    print("  suspicion 0.10 / 0.40 / 0.70 / 0.90  ->  probability "
          + " / ".join(f"{p:.2f}" for p in probe))
    for note in model["notes"]:
        print(f"  Note: {note}")
    print(f"  Saved: {path}   (use: netsteg triage capture.pcap --calibration {path})")
    return 0


def _demo(args) -> int:
    from netsteg.demo.run import run_demo
    r = run_demo(args.work, covers_dir=args.covers, fresh=args.fresh)
    ok = r["recovered"] == r["expected"]
    if args.portal:
        from pathlib import Path

        from netsteg.ai import AIClient
        from netsteg.demo.run import prepare_portal
        from netsteg.scan_server import serve
        portal = prepare_portal(args.work)
        model, thr = Path(args.work) / "model" / "layer3.joblib", Path(args.work) / "model" / "thresholds.json"
        serve(str(portal), model=str(model) if model.exists() else None, thresholds=str(thr) if thr.exists() else None,
              port=args.port, ai=AIClient.from_settings(args.ai))
    return 0 if ok else 1


def _scan(args) -> int:
    from netsteg.scan_server import serve
    from netsteg.ai import AIClient
    ai = AIClient.from_settings(args.ai, args.ai_url, args.ai_model, redact=args.ai_redact)
    serve(args.work, model=args.model, thresholds=args.thresholds, port=args.port,
          open_browser=not args.no_browser, allow_signup=args.allow_signup, ai=ai)
    return 0


def _experiment(args) -> int:
    from netsteg.experiment import run_experiment
    count, size = (200, 256) if args.quick else (args.count, args.size or None)
    run_experiment(args.covers, args.out or f"results/{args.name}", name=args.name, test_covers=args.test_covers,
                   calib_covers=args.calib_covers,
                   count=count, size=size, grayscale=not args.colour, workers=args.workers, use_ml=not args.no_ml,
                   seed=args.seed, n_boot=200 if args.quick else 500)
    return 0


def _carving_eval(args) -> int:
    from netsteg.carving_eval import run_carving_eval
    run_carving_eval(f"results/{args.name}", reps=args.reps, seed=args.seed)
    return 0


def _users(args) -> int:
    from pathlib import Path

    from netsteg.auth import ROLES, UserStore
    store = UserStore(Path(args.work) / "users.json")
    if args.action == "list":
        if not store.users:
            print("No accounts: `netsteg scan` is open on this computer.")
        for name, u in sorted(store.users.items()):
            print(f"  {name:20s} {u.get('role', 'analyst'):10s} MFA {'on ' if u.get('mfa_secret') else 'off'}  created {u.get('created', '?')}")
        return 0
    if not args.name:
        raise ValueError("give a user name, e.g. netsteg users add victor")
    if args.action == "reset-mfa":
        ok = store.mfa_disable(args.name)
        print(f"Two-factor sign-in turned off for {args.name}; they can add it again under Manage account."
              if ok else f"{args.name} has no two-factor sign-in (or no account).")
        return 0
    if args.action == "remove":
        print(f"Removed {args.name}." if store.remove(args.name) else f"No account named {args.name}.")
        return 0
    if args.action == "role":
        if args.role_value not in ROLES:
            raise ValueError("give the role: netsteg users role NAME admin|analyst")
        store.set_role(args.name, args.role_value)
        print(f"{args.name} is now an {args.role_value}."
              + ("" if any(u.get("role") == "admin" for u in store.users.values())
                 else " Warning: no administrator is left, so nobody can clear the case or sweep folders."))
        return 0
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        import getpass
        pw = getpass.getpass(f"Password for {args.name}: ")
        if getpass.getpass("Again: ") != pw:
            raise ValueError("passwords do not match")
    existed = args.name in store.users
    # --role given: use it. Otherwise keep an existing account's role; the very first account is the administrator.
    store.add(args.name, pw, args.role or (None if existed else "admin" if not store.users else "analyst"))
    print(f"{'Updated' if existed else 'Added'} {args.name}. Sign-in is now required for netsteg scan --work {args.work}.")
    return 0


def _audit(args) -> int:
    """netsteg audit verify CASE: 0 = intact keyed chain, 1 = broken (or anchor not found), 2 = older unkeyed chain."""
    from pathlib import Path

    from netsteg.auth import verify_audit
    case = Path(args.case)
    if case.name == "audit.jsonl":
        case = case.parent
    if not (case / "audit.jsonl").is_file():
        raise ValueError(f"no audit.jsonl in {case}")
    v = verify_audit(case, anchor=args.anchor, key=args.key)
    n = v["entries"]
    if v["status"] == "broken":
        print(f"BROKEN at entry {v['broken_at']} of {n}: {v['reason']}.")
        print("  Entries from that one on cannot be trusted. Preserve audit.jsonl as found and report it.")
        return 1
    if v["status"] == "anchor_missing":
        print(f"BROKEN: {v['reason']}.")
        print(f"  The chain itself links up ({n} entries, head {v['head']}), so the missing part is at the end.")
        return 1
    if v["status"] == "empty":
        print("OK: the audit log is empty.")
        return 0
    if v["status"] == "unkeyed":
        print(f"OLDER UNKEYED CHAIN: {n} entries link up, but they were written before keyed chaining.")
        print("  Anyone who could edit the case folder could have rebuilt this chain, so it proves nothing on its own.")
        print(f"  Chain head: {v['head']}")
        return 2
    extra = []
    if v["unkeyed"] or v["legacy"]:
        extra.append(f"the first {v['unkeyed'] + v['legacy']} were written before keyed chaining "
                     "and are protected by the keyed entries after them")
    if v["anchor"]:
        extra.append(f"your anchor is entry {v['anchor']['found_at']}, with {v['anchor']['after']} added since")
    print(f"OK: {n} entries, keyed chain intact" + (f" ({'; '.join(extra)})" if extra else "") + ".")
    print(f"  Chain head: {v['head']}")
    print("  Copy the chain head into your case notes, off this computer: with it, `--anchor` also catches")
    print("  removed entries and a chain rebuilt by someone who can read this install's key.")
    return 0


def _evaluate(args) -> int:
    from netsteg.evaluation.harness import evaluate_run
    r = evaluate_run(args.run_dir, args.manifest, args.out, n_boot=args.bootstrap, seed=args.seed)
    f = r["fused"]
    print(f"Scored {r['n_scored']} image(s): {r['n_stego']} stego, {r['n_cover']} cover "
          f"({r['n_unmatched']} not in manifest)")
    print(f"  Fused ROC-AUC         {f['roc_auc']:.3f}  (95% CI {f['roc_auc_ci95'][0]:.3f} to {f['roc_auc_ci95'][1]:.3f})")
    print(f"  Fused DR at 1% FPR    {f['dr_at_1pct_fpr']:.3f}  "
          f"(95% CI {f['dr_at_1pct_fpr_ci95'][0]:.3f} to {f['dr_at_1pct_fpr_ci95'][1]:.3f})")
    for name, b in r["layers"].items():
        print(f"  {name:11s} AUC {b['roc_auc']:.3f}, DR at 1% FPR {b['dr_at_1pct_fpr']:.3f}, "
              f"McNemar vs fused p={b['mcnemar_vs_fused']['p_value']:.4f}")
    for w in r["workload"]["at_prevalence"]:
        print(f"  Top 10% at {w['ratio']:7s}  finds {w['mean_recall']:.1%} of stego "
              f"(effective {w['effective_ratio']}, {w['covers']} covers)")
    if "calibration" in r:
        k = r["calibration"]
        print(f"  Calibration: Brier {k['brier_raw_suspicion']:.3f} raw -> {k['brier_calibrated']:.3f} calibrated; "
              f"ECE {k['ece_raw_suspicion']:.3f} raw -> {k['ece_calibrated']:.3f} calibrated")
    if r["n_cover"] < 100:
        print(f"  Note: only {r['n_cover']} covers, so 1% FPR means zero false positives.")
    for note in r["notes"]:
        print(f"  Note: {note}")
    print(f"  Results: {r['evaluation_json']}  and  {r['roc_csv']}")
    return 0


def _filters(args) -> int:
    from netsteg.detection import filters
    out = [filters.summary(f) for f in args.files]
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    for r in out:
        if not r["checked"]:
            print(f"{r['file']}: not checked ({r['reason']})")
            continue
        used = ", ".join(f"{k} {v}" for k, v in r["filters_used"].items())
        flag = "  <- pattern looks like hidden bits" if r["looks_like_hidden_bits"] else ""
        print(f"{r['file']}: {r['rows']} rows, {r['rows_matching_pillow']:.0%} match Pillow's choice ({used}){flag}")
    print("Opt-in check, not part of any score; see docs/accuracy.md for its measured limits.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netsteg",
        description="Rank PNG images carved from a PCAP by likelihood of hidden data.",
    )
    parser.add_argument("--version", action="version", version=f"netsteg {__version__}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("intake", help="take a PCAP into custody: hash, copy read-only, record")
    p.add_argument("pcap")
    p.add_argument("--store", default="evidence", help="evidence folder (default: evidence)")
    p.add_argument("--case", default="lab", help="case or run label (default: lab)")
    p.add_argument("--examiner", help="who is taking custody (default: your login name)")
    p.add_argument("--expected-sha256", help="reference hash; otherwise <pcap>.sha256 is used if present")
    p.set_defaults(func=_intake)

    v = sub.add_parser("verify", help="re-hash a working copy against its intake record")
    v.add_argument("record", help="path to intake.json")
    v.set_defaults(func=_verify)

    for name, protos, helptext in (
            ("extract", ("http", "smtp", "ftp", "smb", "carve"),
             "recover PNGs: HTTP, SMTP, FTP, SMB, then signature carving"),
            ("extract-http", ("http",), "HTTP only"),
            ("extract-smtp", ("smtp",), "SMTP only"),
            ("extract-ftp", ("ftp",), "FTP only (Tier 3)"),
            ("extract-smb", ("smb",), "SMB2/3 only (Tier 3)"),
            ("carve", ("carve",), "signature carving only (condition C3 comparison)")):
        e = sub.add_parser(name, help=helptext)
        e.add_argument("pcap")
        e.add_argument("--out", default="results/latest", help="output folder (default results/latest)")
        e.add_argument("--manifest", help="score recovery against this manifest (RQ1)")
        e.add_argument("--transfer-log", help="lab transfer log; only successful transfers count as sent")
        e.set_defaults(func=lambda a, p=protos: _extract(a, p))

    t = sub.add_parser("triage", help="run the full pipeline on a PCAP: carve, detect, rank, report")
    t.add_argument("pcap")
    t.add_argument("--out", default="reports/latest", help="output folder (default reports/latest)")
    t.add_argument("--model", help="trained Layer 3 model; without it L3 is skipped")
    t.add_argument("--calibration", help="calibration file from 'netsteg calibrate'; adds a probability")
    t.add_argument("--thresholds", help="per-layer thresholds from 'netsteg thresholds' (set from clean images)")
    t.set_defaults(func=_triage)

    th = sub.add_parser("thresholds", help="set each layer's fire point from clean images in a labelled run (T-005)")
    th.add_argument("run_dir", help="output folder of a 'netsteg triage' run on labelled data")
    th.add_argument("--manifest", required=True, help="dataset manifest (CSV or JSONL) with sha256 and label")
    th.add_argument("--fpr", type=float, default=0.01, help="share of clean images each layer may fire on")
    th.add_argument("--split", help="use only this manifest split (default: all)")
    th.add_argument("--out", default="models/thresholds.json", help="where to write the thresholds file")
    th.set_defaults(func=_thresholds)

    c = sub.add_parser("calibrate", help="fit suspicion-to-probability calibration from a labelled triage run")
    c.add_argument("run_dir", help="output folder of a 'netsteg triage' run on labelled data")
    c.add_argument("--manifest", required=True, help="dataset manifest (CSV or JSONL) with ground truth")
    c.add_argument("--out", default="models/calibration.json", help="where to write the calibration file")
    c.add_argument("--method", choices=("platt", "isotonic"), default="platt")
    c.add_argument("--split", default="train",
                   help="manifest split to fit on (default train); 'all' uses every matched image")
    c.set_defaults(func=_calibrate)

    u = sub.add_parser("unranked", help="recover PCAP artifacts to unranked JSON (no detection or scoring)")
    u.add_argument("pcap")
    u.add_argument("--out", default="results/latest", help="output folder (default results/latest)")
    u.set_defaults(func=_unranked)

    r = sub.add_parser("report", help="export Contract 4 JSON/NDJSON as HTML and CSV")
    r.add_argument("records")
    r.add_argument("--out", default="reports/latest", help="output folder (default reports/latest)")
    r.set_defaults(func=_report)

    b = sub.add_parser("benchmark", help="measure extraction seconds per decimal 100 MB")
    b.add_argument("pcap")
    b.add_argument("--out", default="results/benchmark.json")
    b.add_argument("--repeats", type=int, default=3)
    b.set_defaults(func=_benchmark)

    bn = sub.add_parser("bench", help="time each detection stage per image and whole-capture throughput")
    bn.add_argument("--work", default="demo_run", help="demo work folder with the capture and model (default demo_run)")
    bn.add_argument("--folder", default="demo-sweep", help="folder of PNGs to time file by file (default demo-sweep)")
    bn.add_argument("--large", help="optional folder of large images (over 1 MP) to time the tiles stage")
    bn.add_argument("--large-limit", type=int, default=10, help="at most this many large images (default 10)")
    bn.add_argument("--repeats", type=int, default=1, help="whole-run repeats; the median is kept (default 1)")
    bn.add_argument("--icons", type=int, default=20, help="distinct images in the repeated-image capture (default 20)")
    bn.add_argument("--copies", type=int, default=50, help="times each is sent in that capture (default 50)")
    bn.add_argument("--out", help="output JSON (default results/bench-<version>.json)")
    bn.set_defaults(func=_bench)

    ev = sub.add_parser("evaluate", help="score a triage run against the dataset manifest (ROC, DR at 1%% FPR)")
    ev.add_argument("run_dir", help="output folder of a 'netsteg triage' run")
    ev.add_argument("--manifest", required=True, help="dataset manifest (CSV or JSONL) with ground truth")
    ev.add_argument("--out", help="where to write evaluation.json and roc.csv (default: the run folder)")
    ev.add_argument("--bootstrap", type=int, default=1000, help="bootstrap replicates for the CIs (default 1000)")
    ev.add_argument("--seed", type=int, default=0)
    ev.set_defaults(func=_evaluate)

    dm = sub.add_parser("demo", help="one-command demo: train, set thresholds, build a capture, triage and score it")
    dm.add_argument("--work", default="demo_run", help="work folder, reused between runs (default demo_run)")
    dm.add_argument("--covers", help="folder of your own cover photos (e.g. a BOSSbase subset) instead of the built-in ones")
    dm.add_argument("--fresh", action="store_true", help="rebuild everything instead of reusing the cached model")
    dm.add_argument("--portal", action="store_true",
                    help="then open the scan portal with the demo capture and a hidden-ZIP sample already loaded")
    dm.add_argument("--port", type=int, default=8765)
    dm.add_argument("--ai", choices=("groq", "openrouter", "huggingface", "ollama"), help="assistant AI mode (see netsteg scan --ai)")
    dm.set_defaults(func=_demo)

    ex = sub.add_parser("experiment", help="evaluate on a real cover database such as BOSSbase 1.01 (RQ2, RQ3, RQ5; RQ4 with --test-covers)")
    ex.add_argument("--covers", required=True, help="folder of cover images (.pgm, .png, .tif, .jpg), e.g. the unzipped BOSSbase_1.01")
    ex.add_argument("--test-covers", help="test on covers from a different source (cover-source mismatch, RQ4), e.g. RAISE")
    ex.add_argument("--calib-covers", help="fit the thresholds on clean covers from this folder instead (recalibration for a new source); "
                                           "if it is the same folder as --test-covers, its covers are split half for calibration, half for test")
    ex.add_argument("--name", default="bossbase", help="experiment name; results go to results/<name>/")
    ex.add_argument("--out", help="output folder (default results/<name>)")
    ex.add_argument("--count", type=int, default=1000, help="covers to use, split 50%% train / 20%% calibration / 30%% test (default 1000)")
    ex.add_argument("--size", type=int, default=512, help="centre-crop size in pixels (default 512, BOSSbase's native size; 0 keeps originals)")
    ex.add_argument("--colour", action="store_true", help="keep colour (default grayscale, as BOSSbase)")
    ex.add_argument("--no-ml", action="store_true", help="skip Layer 3 (faster)")
    ex.add_argument("--workers", type=int, help="parallel processes (default: CPU cores - 1)")
    ex.add_argument("--quick", action="store_true", help="a 10-minute check: 200 covers at 256 px")
    ex.add_argument("--seed", type=int, default=2026)
    ex.set_defaults(func=_experiment)

    ce = sub.add_parser("carving-eval", help="RQ1: byte-exact PNG recovery under capture loss and reordering, vs signature carving alone")
    ce.add_argument("--name", default="carving", help="results go to results/<name>/")
    ce.add_argument("--reps", type=int, default=20, help="captures of 16 PNGs each (default 20 = 320 PNGs)")
    ce.add_argument("--seed", type=int, default=2026)
    ce.set_defaults(func=_carving_eval)

    sc = sub.add_parser("scan", help="open a local page to drop in your own PNGs or captures and scan them")
    sc.add_argument("--work", default="scan_session", help="where scanned files are kept (default scan_session)")
    sc.add_argument("--model", help="Layer 3 model (default: demo_run/model/layer3.joblib if present)")
    sc.add_argument("--thresholds", help="thresholds file (default: demo_run/model/thresholds.json if present)")
    sc.add_argument("--port", type=int, default=8765)
    sc.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    sc.add_argument("--allow-signup", action="store_true",
                    help="let new analysts create their own (analyst) account on the sign-in page. Off by default: "
                         "accounts are made with `netsteg users add`")
    sc.add_argument("--no-signup", action="store_true", help=argparse.SUPPRESS)   # the default now; kept for old scripts
    sc.add_argument("--ai", metavar="PROVIDER", choices=("groq", "openrouter", "huggingface", "ollama"),
                    help="let the assistant use an open-weight AI model: groq, openrouter, huggingface (online, key from "
                         "GROQ_API_KEY / OPENROUTER_API_KEY / HF_TOKEN) or ollama (on this computer). Off by default")
    sc.add_argument("--ai-model", help="model name for --ai (default: openai/gpt-oss-120b online, llama3.1 for ollama)")
    sc.add_argument("--ai-url", help="any OpenAI-compatible base URL instead of a preset (key from NETSTEG_AI_KEY)")
    sc.add_argument("--ai-redact", action="store_true", help="mask IP addresses and file names before anything is sent to the AI")
    sc.set_defaults(func=_scan)

    us = sub.add_parser("users", help="manage analyst accounts for `netsteg scan` (sign-in is required once one exists)")
    us.add_argument("action", choices=("add", "remove", "list", "reset-mfa", "role"),
                    help="reset-mfa: turn off two-factor sign-in for someone who lost their phone and recovery codes; "
                         "role NAME admin|analyst: only admins may clear the case or sweep folders")
    us.add_argument("name", nargs="?")
    us.add_argument("role_value", nargs="?", metavar="ROLE", help="for `role`: admin or analyst")
    us.add_argument("--work", default="scan_session", help="scan folder holding users.json (default scan_session)")
    us.add_argument("--role", choices=("admin", "analyst"), default=None,
                    help="for `add`: default keeps an existing account's role; the first account is the admin")
    us.add_argument("--password-stdin", action="store_true", help="read the password from standard input (scripts)")
    us.set_defaults(func=_users)

    fl = sub.add_parser("filters", help="opt-in: compare each PNG row's filter byte with Pillow's choice (not scored)")
    fl.add_argument("files", nargs="+")
    fl.add_argument("--json", action="store_true", help="print JSON instead of one line per file")
    fl.set_defaults(func=_filters)

    au = sub.add_parser("audit", help="check a case's audit log: keyed hash chain, optional external anchor")
    au.add_argument("action", choices=("verify",))
    au.add_argument("case", help="the case (scan) folder holding audit.jsonl")
    au.add_argument("--anchor", help="a chain head you noted earlier outside this computer; it must still be in the chain")
    au.add_argument("--key", help="audit key file to check with (default: this install's key, $NETSTEG_HOME/audit.key)")
    au.set_defaults(func=_audit)

    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
