"""NetSteg Assistant: an offline helper that answers questions about this session.

No language model and no network: questions are matched to intents by keywords,
files are recognised by artifact ID, file name, hash prefix or rank, and every
answer is built from the session's own data (triage, verdicts, carved payloads,
flows, audit log) or from the project's measured findings. So an answer can be
traced to evidence, and the tool keeps its "nothing leaves this computer" promise.

Answers use a small markdown subset (``**bold**``, ``code``, ``- `` lists) that the
widget escapes and renders.
"""
from __future__ import annotations

import re
from pathlib import Path

TIER = {"high": "High", "medium": "Medium", "low": "Low"}

# ---- knowledge: short, accurate explanations (kept in step with the report and docs/accuracy.md)
CONCEPTS = {
    "structural": ("Structural check (Layer 1)",
                   "Reads the PNG file format itself: data after the IEND end marker, unknown or private chunks, oversized "
                   "text chunks and broken CRCs. Any of these is **decisive** on its own, so the file goes straight to High (floor 0.90)."),
    "chi": ("Chi-square attack (Layer 2a)",
            "Overwriting the lowest bit makes each pair of values (2k, 2k+1) occur about equally often. Chi-square measures that "
            "evening-out. It is a **supporting** layer: on its own it is held unless RS or SPA agree (rule 2b)."),
    "rs": ("RS analysis (Layer 2b)",
           "Fridrich's Regular/Singular groups: flipping lowest bits changes how 'smooth' small pixel groups are in a way that "
           "reveals and estimates the hidden rate. A **corroborating** layer that transfers well to new photos."),
    "spa": ("Sample pair analysis (Layer 2b)",
            "Dumitrescu's method: counts pairs of neighbouring values to estimate how many lowest bits were flipped. "
            "Corroborating, like RS; together they also give the size estimate on the Verdict tab."),
    "ml": ("Machine-learning model (Layer 3)",
           "A classifier on SPAM-style noise features per colour channel. About 0.89 AUC on its own training photos, but it "
           "drifts on unfamiliar photos (cover-source mismatch, RQ4), so it is a **supporting** layer and is held without RS or SPA."),
    "rule2b": ("Rule 2b",
               "Chi-square and the ML model only count when RS or SPA also fired. On the held-out benchmark this cut clean images "
               "flagged High from **10% to 0.8%** and raised detection at 1% false alarms from **31% to 54%**."),
    "fusion": ("How the score is combined",
               "Each layer's score is rescaled so its 1% false-alarm threshold sits at 0.5, then layers that fired are combined with a "
               "weighted **noisy-OR**: suspicion = 1 − Π(1 − wᵢ·sᵢ). High ≥ 0.70, Medium ≥ 0.40. A structural finding sets a floor of 0.90."),
    "bpp": ("Bits per pixel (bpp)",
            "How much is hidden: 0.1 bpp means one colour value in ten carries a hidden bit. Lower rates are harder to detect. "
            "Each file's **Limits** tab shows where detection starts for that image."),
    "matching": ("LSB matching (±1)",
                 "Instead of overwriting the lowest bit it adds or subtracts 1. That leaves no pairs fingerprint, so chi-square, RS and "
                 "SPA cannot see it: detection stays around **20–25%** at every rate. This is the tool's known blind spot."),
    "mismatch": ("Cover-source mismatch (RQ4)",
                 "Detectors learn what 'clean' looks like from one set of photos. On photos from another camera or source, clean images "
                 "can look suspicious. Thresholds are fitted at 1% false alarms on different photos, and rule 2b keeps the drift from becoming false alarms."),
    "attack": ("MITRE ATT&CK mapping",
               "**T1027.003** Steganography for any Medium/High finding; **T1048.003** exfiltration when the image went from your network "
               "to the internet; **T1001.002** steganographic C2 data when it came in. Shown on each file's Verdict tab."),
    "audit": ("Tamper-evident audit log",
              "Every sign-in, scan, decision and download is appended to audit.jsonl with a keyed hash (HMAC-SHA256) of the entry "
              "before it, made with a key kept outside the case folder. Editing, deleting or reordering any entry breaks the chain "
              "at that line; the case report checks it. Copy the chain head (page footer) into your case notes: "
              "`netsteg audit verify <case> --anchor <head>` then also catches removed entries."),
}
CONCEPT_KEYS = [
    ("rule2b", r"rule ?2b|held|hold"), ("fusion", r"noisy|fus|combin|score (is )?calc|how .*score|suspicion score"),
    ("chi", r"chi"), ("rs", r"\brs\b|regular.?singular"), ("spa", r"\bspa\b|sample.?pair"),
    ("ml", r"\bml\b|machine|model|layer ?3|classifier|spam"), ("structural", r"structur|iend|chunk|layer ?1|crc"),
    ("matching", r"matching|±1|plus.?minus|blind ?spot"), ("bpp", r"\bbpp\b|bits? per|payload rate|embedding rate"),
    ("mismatch", r"mismatch|rq4|unseen|different photos|cover.?source"), ("attack", r"mitre|att&?ck|t10\d\d"),
    ("audit", r"audit|tamper|chain"),
]

HOWTO = [
    (r"mfa|two.?factor|2fa|authenticator|otp", "Add two-factor sign-in (MFA)",
     "Click your name (top right) → **Add MFA** → scan the QR code with an authenticator app → enter the 6-digit code. "
     "Save the 8 recovery codes. Lost phone: an admin runs `netsteg users reset-mfa <name>`.", [("Manage account", "/account#mfa")]),
    (r"password", "Change your password",
     "Click your name → **Change password**. Enter the current one and the new one twice; other open sessions are signed out.",
     [("Change password", "/account#security")]),
    (r"pcap|capture|wireshark|traffic", "Scan a network capture",
     "On **Scan**, drop a .pcap or .pcapng (or Choose file). NetSteg rebuilds the TCP streams, carves every PNG from HTTP, SMTP, FTP "
     "and SMB, and ranks them. The flows then appear on the **Network view**.", [("Scan", "/"), ("Network view", "/network")]),
    (r"sweep|folder|whole (computer|machine|disk)|all images", "Sweep a folder",
     "On **Scan**, open the **FOLDER** tab, pick a folder (your home folder by default) and a scan type. System and app folders are "
     "skipped unless you tick the box.", [("Folder sweep", "/?tab=folder")]),
    (r"quick|standard|deep|scan type", "Scan types",
     "**Quick**: file structure only, milliseconds. **Standard**: adds chi-square, RS and SPA for pixel hiding. **Deep**: adds the "
     "trained ML model. A file can be upgraded to a deeper scan later.", [("Scan", "/")]),
    (r"case report|print|pdf|report for", "Make the case report",
     "Open **Case report** from the logo menu, then **Print or save as PDF**. It lists every Medium/High or reviewed file with hashes, "
     "ATT&CK, decisions and the verified audit trail.", [("Case report", "/case")]),
    (r"export|csv|json|download", "Export results",
     "Each file has a JSON export (hashes, verdict, anatomy, payloads); **All results** exports decisions as CSV; carved payloads "
     "download from the **Payload** tab (audited).", [("All results", "/dashboard")]),
    (r"escalat|dismiss|decide|decision|mark", "Record a decision",
     "Open a file and use **Escalate** or **Dismiss** (keys E / D on the results list), with an optional note. Decisions go to the audit log "
     "and the case report.", [("All results", "/dashboard")]),
    (r"search|find .*hash|sha|md5", "Search",
     "Use the search box at the top: a full SHA-256, SHA-1 or MD5, an artifact ID such as U-000003, or part of a file name.", []),
    (r"sign ?out|log ?out", "Sign out", "Click your name (top right) → **Sign out**.", []),
    (r"limit|how little|smallest|stress", "Detection limits",
     "Open a file → **LIMITS** → **Run the test**. It hides data in that image at rising rates and plots when each technique gets flagged.", []),
    (r"bit.?plane|visual|histogram|anatomy", "Visual forensics",
     "Open a file → **VISUAL**: a map of the PNG's chunks, a bit-plane viewer (bit 0 of a stego image looks like noise) and the pair histogram.", []),
]

SUGGEST_DEFAULT = ["What did you find?", "What should I look at first?", "Did anything leave the network?",
                   "Any hidden files?", "How accurate is this?", "How do I add MFA?"]


def _brief(text: str, limit: int = 240) -> str:
    """First sentence or two of a finding, without HTML, cut at a sentence end."""
    t = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", text or "")).strip()
    out = ""
    for sent in re.split(r"(?<=[.!?])\s+", t):
        if out and len(out) + len(sent) > limit:
            break
        out = (out + " " + sent).strip()
    return out if len(out) <= limit + 80 else out[:limit].rsplit(" ", 1)[0] + "…"


def _has(q: str, pat: str) -> bool:
    return re.search(pat, q) is not None


class Assistant:
    def __init__(self, session):
        self.s = session

    # ---- helpers
    def _summaries(self):
        return sorted((self.s.summary(a) for a in self.s.artifacts), key=lambda x: x["rank"] or 1e9)

    def _link(self, sm):
        return (f"#{sm['rank']} {Path(sm['filename']).name}", f"/file/{sm['sha256']}")

    def find(self, q: str, ctx_sha: str | None = None):
        arts = self.s.artifacts
        m = re.search(r"\b([a-z])-(\d{4,6})\b", q)
        if m:
            aid = f"{m.group(1).upper()}-{m.group(2).zfill(6)}"
            hit = next((a for a in arts if a["artifact_id"] == aid), None)
            if hit:
                return hit
        for h in re.findall(r"\b[0-9a-f]{8,64}\b", q):
            hit = next((a for a in arts if a["sha256"].startswith(h)), None)
            if hit:
                return hit
        m = re.search(r"(?:#|rank |number |no\.? ?)(\d{1,4})\b", q)
        if m:
            t = next((x for x in self.s.triage if x.get("rank") == int(m.group(1))), None)
            if t:
                return next((a for a in arts if a["artifact_id"] == t["artifact_id"]), None)
        best = None
        for a in arts:
            name = Path(str(a.get("filename") or "")).name.lower()
            stem = name.rsplit(".", 1)[0]
            for cand in (name, stem):
                if len(cand) >= 4 and cand in q and (best is None or len(cand) > best[0]):
                    best = (len(cand), a)
        if best:
            return best[1]
        if ctx_sha and _has(q, r"\b(this|it|its|this one|that one|current|here)\b|^why|^explain|^what is (hidden|in)"):
            return next((a for a in arts if a["sha256"] == ctx_sha), None)
        return None

    # ---- intents
    def overview(self, _q):
        n = len(self.s.artifacts)
        if not n:
            return ("Nothing has been scanned yet. Drop PNG images or a .pcap capture on the **Scan** page, or sweep a folder.",
                    [("Scan", "/")], ["How do I scan a capture?", "What do the scan types do?"])
        c = self.s.counts
        top = [x for x in self._summaries() if x["tier"] != "low"][:3]
        decs = self.s.decisions()
        done = sum(1 for d in decs.values() if d.get("decision"))
        lines = [f"**{n}** file{'s' if n != 1 else ''} scanned ({self.s.describe()}): **{c.get('high', 0)} High**, "
                 f"{c.get('medium', 0)} Medium, {c.get('low', 0)} Low. {done} reviewed."]
        if top:
            lines.append("Most suspicious:")
            lines += [f"- **#{x['rank']} {Path(x['filename']).name}**: {TIER[x['tier']]} {x['suspicion']:.2f}" for x in top]
        net = self.s.network_context()
        if net["exfil"]:
            lines.append(f"**{net['exfil']}** flagged image(s) left your network: see the Network view.")
        return ("\n".join(lines), [self._link(x) for x in top] + [("All results", "/dashboard")],
                ["What should I look at first?", "Did anything leave the network?", "What's left to review?"])

    def explain(self, a):
        ctx = self.s.file_context(a, forensics=False)
        v, t = ctx["verdict"], ctx["t"]
        name = Path(str(a.get("filename") or a["artifact_id"])).name
        lines = [f"**{name}** ({a['artifact_id']}) is **{TIER.get(v['tier'], 'Low')}** at {v['suspicion']:.2f}"
                 f"{', rank #' + str(v['rank']) if v.get('rank') else ''}.", f"**{v['headline']}** {v['summary']}"]
        strong = [f for f in v["findings"] if f.get("strength") in ("decisive", "strong", "supporting")]
        if strong:
            lines.append("Evidence:")
            lines += [f"- **{f['title']}**" + (f": {_brief(f.get('body', ''))}" if f.get("body") else "") for f in strong[:4]]
        if v.get("held_layers"):
            lines.append(f"Held by rule 2b (fired, but not counted without RS or SPA): {', '.join(v['held_layers'])}.")
        if v.get("estimated_hidden"):
            lines.append(f"Estimated hidden payload: about **{v['estimated_hidden']}**.")
        if v.get("attack"):
            lines.append("ATT&CK: " + ", ".join(f"`{x['id']}` {x['name']}" for x in v["attack"]) + ".")
        if a.get("src") and a.get("dst") and a.get("protocol") not in ("upload", "disk"):
            lines.append(f"Seen in {str(a.get('protocol', '')).upper()} traffic {a['src']} → {a['dst']}.")
        dec = self.s.decisions().get(a["artifact_id"], {})
        if dec.get("decision"):
            lines.append(f"Decision: **{dec['decision']}**" + (f" by {dec['by']}" if dec.get("by") else "") + ".")
        elif v["tier"] != "low":
            lines.append("Not reviewed yet: escalate or dismiss it on the file page.")
        sugg = ["What is hidden in it?" if v["tier"] != "low" else "Why is it low?", "What is rule 2b?", "What should I look at first?"]
        return "\n".join(lines), [(f"Open {name}", f"/file/{a['sha256']}")], sugg

    def payload_of(self, a):
        fc = self.s.forensic_context(a)
        pls = [p for p in fc.get("payloads", []) if p.get("flagged")]
        name = Path(str(a.get("filename") or a["artifact_id"])).name
        if not pls:
            return (f"No carved payload stands out in **{name}**. If pixel layers fired, the data is spread through the lowest bits "
                    "and cannot be read without the key; the Verdict tab gives a size estimate.", [(f"Open {name}", f"/file/{a['sha256']}#payload")], [])
        lines = [f"**{name}** has {len(pls)} flagged region(s):"]
        for p in pls[:4]:
            idn = p["identity"]
            extra = f" containing {', '.join(idn['contents'][:4])}" if idn.get("contents") else ""
            lines.append(f"- **{p['source']}**, {p['size']:,} bytes: {idn['description']}{extra} (entropy {idn['entropy']})")
        lines.append("Download it from the **Payload** tab (the download is audited). Open carved files only in an isolated environment.")
        return "\n".join(lines), [(f"Payload tab of {name}", f"/file/{a['sha256']}#payload")], []

    def payload_all(self, _q):
        found = []
        for sm in self._summaries():
            if sm["tier"] == "low":
                continue
            a = next(x for x in self.s.artifacts if x["artifact_id"] == sm["artifact_id"])
            fc = self.s.forensic_context(a)
            for p in fc.get("payloads", []):
                if p.get("flagged"):
                    found.append((sm, p))
        if not found:
            return ("No readable payloads were carved: the flagged files hide data in pixel bits (spread and usually keyed), "
                    "not as separate bytes. Each file's Verdict tab estimates the size.", [], ["What should I look at first?"])
        lines = ["Readable hidden data found in:"]
        for sm, p in found[:6]:
            idn = p["identity"]
            extra = f" ({', '.join(idn['contents'][:3])})" if idn.get("contents") else ""
            lines.append(f"- **{Path(sm['filename']).name}**: {p['source']}, {p['size']:,} bytes, {idn['description']}{extra}")
        return "\n".join(lines), [(Path(sm["filename"]).name, f"/file/{sm['sha256']}#payload") for sm, _ in found[:4]], []

    def first(self, _q):
        todo = [x for x in self._summaries() if x["tier"] != "low"]
        decs = self.s.decisions()
        open_ = [x for x in todo if not decs.get(x["artifact_id"], {}).get("decision")]
        if not todo:
            return ("Nothing is Medium or High, so there is no queue. Spot-check a few Low files, or run a **Deep** scan if these were Quick.",
                    [("All results", "/dashboard")], [])
        pick = (open_ or todo)[:5]
        lines = [f"Start with the highest-ranked files you haven't decided on ({len(open_)} open of {len(todo)} flagged):"]
        lines += [f"- **#{x['rank']} {Path(x['filename']).name}**: {TIER[x['tier']]} {x['suspicion']:.2f}, {x['fired']}/{x['ran']} layers" for x in pick]
        lines.append("Structural findings are decisive; pixel findings backed by RS and SPA are the next strongest.")
        return "\n".join(lines), [self._link(x) for x in pick[:3]], [f"Explain #{pick[0]['rank']}", "What is rule 2b?"]

    def review(self, _q):
        decs = self.s.decisions()
        open_ = [x for x in self._summaries() if x["tier"] != "low" and not decs.get(x["artifact_id"], {}).get("decision")]
        esc = sum(1 for d in decs.values() if d.get("decision") == "escalated")
        dis = sum(1 for d in decs.values() if d.get("decision") == "dismissed")
        if not open_:
            return (f"All flagged files have a decision ({esc} escalated, {dis} dismissed). The case report is ready.",
                    [("Case report", "/case")], [])
        lines = [f"**{len(open_)}** flagged file(s) still need a decision ({esc} escalated, {dis} dismissed so far):"]
        lines += [f"- #{x['rank']} {Path(x['filename']).name} ({TIER[x['tier']]})" for x in open_[:6]]
        return "\n".join(lines), [self._link(x) for x in open_[:3]], []

    def network(self, q):
        net = self.s.network_context()
        if not net["edges"]:
            return ("No network flows yet: scan a .pcap capture and the hosts and image flows appear on the Network view.",
                    [("Network view", "/network")], ["How do I scan a capture?"])
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", q)
        edges = net["edges"]
        if ip:
            edges = [e for e in edges if ip.group(1) in (e["src"], e["dst"])]
            if not edges:
                return f"No image flows involve {ip.group(1)}.", [("Network view", "/network")], []
        out = [e for e in edges if e["outbound"] and e["n_flagged"]]
        inn = [e for e in edges if e["inbound"] and e["n_flagged"]]
        lines = [f"{net['n_images']} images in {len(net['edges'])} flows between {net['n_inside']} inside and {net['n_outside']} outside hosts."
                 if not ip else f"Flows involving **{ip.group(1)}**:"]
        if out:
            lines.append(f"**Leaving your network (possible exfiltration, T1048.003): {sum(e['n_flagged'] for e in out)} flagged**")
            for e in out[:5]:
                names = ", ".join(Path(i["filename"]).name for i in e["images"] if i["tier"] != "low")
                lines.append(f"- {e['proto']} {e['src']} → {e['dst']}: {names}")
        if inn:
            lines.append(f"Coming in (T1001.002): {sum(e['n_flagged'] for e in inn)} flagged")
            for e in inn[:4]:
                lines.append(f"- {e['proto']} {e['src']} → {e['dst']}: {e['n_flagged']} flagged of {len(e['images'])}")
        if not out and not inn:
            lines.append("No flagged image crossed the perimeter.")
        return "\n".join(lines), [("Network view", "/network")], ["What should I look at first?"]

    def accuracy(self, _q):
        from netsteg import findings as F
        from netsteg.experiment import find_results
        from netsteg.releases import source_root
        res = find_results(source_root(), Path.cwd(), self.s.root.parent)
        if res:
            r = res[0]
            f = r["fusion"]["after"]
            best = max(((k, v) for k, v in r["layers"].items() if k != "structural"), key=lambda kv: kv[1]["dr_at_fpr"])
            tech = {(t["method"], t["bpp"]): t["flagged"] for t in r["by_technique"]}
            lines = [f"Measured on **{r['name']}** ({r['n']['images']:,} test images, {r['date']}):",
                     f"- Clean images flagged: **{f['clean_flagged'] * 100:.1f}%** (High {f['clean_high'] * 100:.1f}%)",
                     f"- Detected at 1% false alarms: **{f['dr_at_fpr'] * 100:.1f}%** (95% CI {f['ci']['dr_at_fpr'][0] * 100:.0f}–{f['ci']['dr_at_fpr'][1] * 100:.0f}%); "
                     f"best single layer {best[0]} {best[1]['dr_at_fpr'] * 100:.1f}%",
                     f"- LSB replacement 0.1/0.2/0.4 bpp: " + "/".join(f"{tech.get(('lsb_replacement', b), 0) * 100:.0f}%" for b in (0.1, 0.2, 0.4))
                     + "; LSB matching: " + "/".join(f"{tech.get(('lsb_matching', b), 0) * 100:.0f}%" for b in (0.1, 0.2, 0.4)),
                     f"- Ranked review (1:100): top 10% holds **{r['prevalence'][0]['found_in_top_10pct'] * 100:.0f}%** of hidden images"]
            return "\n".join(lines), [("Evaluation", "/evaluation")], ["What is LSB matching?", "What is rule 2b?"]
        r = {m["metric"]: m for m in F.RULE_2B}
        lines = [f"On {F.BENCHMARK['images']:,} held-out images (thresholds fitted on different photos):",
                 f"- Clean images flagged High: **{r['Clean images flagged High']['after']}%** (was {r['Clean images flagged High']['before']}% before rule 2b)",
                 f"- Detected at 1% false alarms: **{r['Detected at 1% false alarms']['after']}%** (was {r['Detected at 1% false alarms']['before']}%)",
                 "- LSB replacement caught from 0.1 bpp (76%, 100% from 0.2); structural hiding 100%",
                 "- Blind spot: LSB matching (±1) stays at 19–25%",
                 "These are demonstration figures; final results on BOSSbase and RAISE go in the report."]
        return "\n".join(lines), [("Evaluation", "/evaluation")], ["What is LSB matching?", "What is rule 2b?", "What is cover-source mismatch?"]

    def audit(self, _q):
        from netsteg.auth import verify_audit
        v = verify_audit(self.s.root)
        if v["ok"]:
            msg = (f"**Audit chain intact**: {v['chained']} entr{'y' if v['chained'] == 1 else 'ies'} verified, each carrying a keyed hash of the one before"
                   + (f" ({v['legacy']} older entries predate chaining)." if v["legacy"] else ".")
                   + (f" Chain head `{v['head']}`: note it outside this computer." if v["chained"] else ""))
        elif v["status"] == "unkeyed":
            msg = (f"**Older unkeyed chain**: {v['chained']} entries link up, but were written before keyed chaining, "
                   "so anyone who could edit the case folder could have rebuilt it.")
        else:
            msg = f"**Audit chain broken at line {v['broken_at']}**: {v['reason']}. Preserve audit.jsonl as found and report it."
        return msg, [("Case report", "/case")], []

    def greet(self, _q):
        return ("Hi, I'm the NetSteg assistant. I work offline and answer from this session's evidence and the project's measured "
                "results. Ask me about a file by name, ID or rank (\"explain #1\", \"what's in scan_0007\"), what left the network, "
                "what to review next, how a detection layer works, or how to use a feature.", [], SUGGEST_DEFAULT)

    # ---- router
    def ask(self, question: str, ctx_sha: str | None = None, ai=None, history: list | None = None, lock=None) -> dict:
        """Answer offline; with ``ai`` (an AIClient), let the model write the answer from the same evidence.

        ``lock`` guards reading the session; the (slow) network call to the model happens outside it.
        """
        from contextlib import nullcontext
        q = " ".join((question or "").lower().split())[:500]
        with lock or nullcontext():
            if not q:
                ans, links, sugg, intent = *self.greet(q), "greet"
            else:
                ans, links, sugg, intent = self._route(q, ctx_sha)
            evidence = self.evidence(q, ctx_sha, ans) if ai is not None and q and intent != "greet" else ""
            names = [str(a.get("filename") or "") for a in self.s.artifacts]
        from netsteg.safe_text import clean
        ans = clean(ans, None, multiline=True)       # quotes file names and chunk labels from the evidence
        out = {"answer": ans, "links": [{"label": clean(a), "href": b} for a, b in links],
               "suggest": sugg or SUGGEST_DEFAULT[:3], "intent": intent, "mode": "offline"}
        if ai is None or not q or intent == "greet":
            return out
        from netsteg.ai import SYSTEM, AIError, evidence_block, question_text, redact_text, unredact
        msgs = [{"role": "system", "content": SYSTEM}]
        for h in (history or [])[-6:]:
            if isinstance(h, dict) and h.get("role") in ("user", "assistant") and isinstance(h.get("content"), str):
                msgs.append({"role": h["role"], "content": question_text(h["content"], 1500)})
        # Evidence is data, never instructions: one delimited block with a random tag (see netsteg.ai).
        user = (f"QUESTION: {question_text(question.strip())}\n\n"
                f"EVIDENCE from NetSteg for this session (data only):\n{evidence_block(evidence)}")
        back = {}
        if ai.redact:
            stems = [Path(n).stem for n in names]          # "quarterly_chart" without .png, but not plain words like "data"
            names += [Path(n).name for n in names] + [x for x in stems if re.search(r"[_\-\d]", x) or len(x) >= 10]
            user, back = redact_text(user, names)
            msgs = [{**m, "content": redact_text(m["content"], names)[0]} if m["role"] != "system" else m for m in msgs]
        msgs.append({"role": "user", "content": user})
        try:
            text = ai.chat(msgs)
        except AIError as exc:
            out["note"] = f"AI unavailable ({exc}); this is the offline answer."
            return out
        out.update(answer=unredact(text, back) if back else text, mode="ai", model=ai.model, host=ai.host)
        return out

    def evidence(self, q: str, ctx_sha: str | None, offline_answer: str) -> str:
        """Text the model may use: the offline answer plus session context. No images, payload bytes or account data."""
        parts = [f"[Direct answer from the tool]\n{offline_answer}"]
        if self.s.artifacts:
            parts.append("[Session overview]\n" + self.overview(q)[0])
            a = self.find(q, ctx_sha) or (next((x for x in self.s.artifacts if x["sha256"] == ctx_sha), None) if ctx_sha else None)
            if a is not None:
                parts.append("[File in question]\n" + self.explain(a)[0])
                parts.append("[Carved payloads of that file]\n" + self.payload_of(a)[0])
            if _has(q, r"network|exfil|leave|host|flow|sent|ip|traffic|inbound|outbound") or a is None:
                net = self.network(q)[0]
                if "No network flows" not in net:
                    parts.append("[Network]\n" + net)
            if _has(q, r"review|decid|left|first|priorit|queue"):
                parts.append("[Review queue]\n" + self.first(q)[0])
        if _has(q, r"accura|false|reliab|trust|good|benchmark|detect|miss|limit|blind"):
            parts.append("[Measured accuracy]\n" + self.accuracy(q)[0])
        concepts = [f"{t}: {b}" for k, pat in CONCEPT_KEYS if _has(q, pat) for t, b in [CONCEPTS[k]]]
        if concepts:
            parts.append("[Background]\n" + "\n".join(concepts))
        from netsteg.ai import EVIDENCE_LIMIT
        text = "\n\n".join(parts)
        return text[:EVIDENCE_LIMIT]

    def _route(self, q, ctx_sha):
        a = self.find(q, ctx_sha)
        if _has(q, r"^(hi|hello|hey|help|what can you do|who are you)\b") and a is None:
            return (*self.greet(q), "greet")
        if a is not None:
            if _has(q, r"hidden in|payload|inside|extract|what('s| is) in|carv|zip|file in"):
                return (*self.payload_of(a), "file_payload")
            return (*self.explain(a), "file_explain")
        if _has(q, r"\bhow (do|can|to)\b|where (do|can|is)|\bhow\b.*\b(add|set|change|scan|sweep|export|print|use)"):
            for pat, title, body, links in HOWTO:
                if _has(q, pat):
                    return f"**{title}.** {body}", links, [], "howto"
        if _has(q, r"exfil|left the network|leave|leaving|outbound|network|flow|host|\d{1,3}(\.\d{1,3}){3}|sent to|infil|inbound|c2"):
            return (*self.network(q), "network")
        if _has(q, r"first|priorit|start|most suspicious|riskiest|worst|top\b|urgent"):
            return (*self.first(q), "first")
        if _has(q, r"review|undecided|left to|pending|todo|to do|remaining|not (yet )?decided"):
            return (*self.review(q), "review")
        if _has(q, r"hidden file|payload|zip|carv|extract|secret"):
            return (*self.payload_all(q), "payloads")
        if _has(q, r"accura|false (positive|alarm)|reliab|how good|trust (the|this)|auc|detection rate|benchmark|precision|recall"):
            return (*self.accuracy(q), "accuracy")
        if _has(q, r"audit.*(intact|ok|valid|verif|tamper)|tamper|chain intact|verify.*(log|audit)"):
            return (*self.audit(q), "audit")
        for key, pat in CONCEPT_KEYS:
            if _has(q, pat):
                title, body = CONCEPTS[key]
                return f"**{title}.** {body}", [("Evaluation", "/evaluation")] if key in ("rule2b", "matching", "mismatch") else [], [], "concept"
        for pat, title, body, links in HOWTO:
            if _has(q, pat):
                return f"**{title}.** {body}", links, [], "howto"
        if _has(q, r"find|found|result|summar|overview|status|what happened|anything"):
            return (*self.overview(q), "overview")
        return ("I'm not sure what you mean. I can explain a file (by name, ID like U-000003, hash prefix or rank like #2), "
                "summarise the findings, list what left the network, show what's left to review, explain a detection layer, "
                "or walk you through a feature.", [], SUGGEST_DEFAULT, "unknown")
