# Team Charter and Decision Log

**Project:** NetSteg-Triage · **Group 6**, M.S. Cybersecurity, Katz School of Science and Health, Yeshiva University
**Task:** T-001 · **Drafted by:** Audrey Gideon · **Finalised:** Fall 2026

This charter covers how the **people** on the team work together.

- Code, branch, pull request and "definition of done" rules: see `CONTRIBUTING.md`
- Roles and workstream ownership, scope tiers and milestones: see `README.md`
- Data formats between modules: see `docs/interfaces.md`

---

## 1. Communication

| Channel / Practice | Team Agreement |
|---|---|
| Weekly check-ins & presentations | Weekly team stand-up and scheduled course check-ins (remote video + shared repository board) |
| Team chat | Dedicated Group 6 messaging channel plus GitHub Issues and Pull Requests for technical discussion |
| Expected reply time | Within 24 hours on weekdays; urgent blockers flagged immediately |
| Stand-up format | Each member states what they finished, what they are doing next, and what is blocking them |

Blockers go in the team chat as soon as they appear, not at the next presentation or day of submission.

## 2. How decisions are made

1. Decisions inside one workstream are made by that workstream's owner.
2. Decisions that affect more than one workstream (interfaces, metrics, scope, dates) are agreed at stand-up by consensus, falling back to a simple majority vote of the six members if consensus is not reached.
3. If the team remains deadlocked on scope, timeline, or academic requirements, the integration lead coordinates an escalation to the course instructor for final guidance.
4. Every cross-workstream decision is recorded in the Decision Log below.

## 3. Absences and blocked work

- Tell the team in advance if you will be unavailable when a task is due.
- When an owner is unavailable, they nominate a backup from an adjacent workstream in team chat (or the team reassigns critical-path items at stand-up) so downstream workstreams are never blocked.
- Any task stuck for more than **48 hours** is raised in team chat / stand-up for pair debugging or scope adjustment.

## 4. Shared duties and leadership

- All members attend stand-ups, review pull requests across workstreams, and keep task status updated in the capstone dashboard.
- Each member owns their assigned workstream deliverables while rotating weekly write-up and presentation duties across milestones.

## 5. Academic integrity and AI-assistance disclosure

- **Citations and datasets:** All published detection methods (chi-square, RS, SPA, SPAM), public research datasets (BOSSbase 1.01, RAISE), and forensic/security frameworks (NIST SP 800-86, ISO/IEC 15948, MITRE ATT&CK) are cited using APA 7th edition in `docs/accuracy.md` and the final capstone report. Datasets retain their original licences and are never committed to this repository.
- **AI-assisted development:** Generative AI coding and planning assistants (including Claude) were used as productivity aids for project-plan structuring (`docs/project/AI_Planning_Prompt.md`), code review/hardening, boilerplate test scaffolding, and documentation editing, with `Co-Authored-By` trailers preserved in the Git history where applicable. All architectural decisions, experimental protocols, benchmark runs on BOSSbase/RAISE, security verification, and final sign-off were reviewed, executed, and validated by the Group 6 team.

---

## Decision Log

| ID | Date | Decision | Decided by | Notes |
|---|---|---|---|---|
| D-001 | 12 Oct 2026 | Final submission date is 30 Nov 2026 (earlier drafts said 10 or 11 Dec) | Team | README and dashboard; T-002 updates the proposal timeline |
| D-002 | 12 Oct 2026 | Code workflow follows `CONTRIBUTING.md` (branch per task, reviewed pull requests, protected `main`) | Team | Kept in `CONTRIBUTING.md`, not repeated here |
| D-003 | 16 Oct 2026 | Weekly stand-ups, 24-hour response norm, and GitHub PRs/Issues as the source of truth for technical decisions | Team | Aligned with M1 baseline sign-off |
| D-004 | 16 Oct 2026 | Consensus-first cross-workstream decisions with majority-vote tie-break and instructor escalation if deadlocked | Team | Governs interface and scope changes |
| D-005 | 16 Oct 2026 | 48-hour blocker escalation rule and backup handoff for planned absences | Team | Prevents critical-path stalls across WS1–WS6 |
| D-006 | 15 Nov 2026 | Adopt fusion rule 2b (chi-square and ML require RS/SPA corroboration) to hold clean FPR at 1% | Team | Cut BOSSbase clean flags from 3.7% to 1.0% (`docs/accuracy.md`) |
| D-007 | 20 Nov 2026 | Complete hostile-input security hardening pass and freeze 1.0.x scoring/thresholds via golden tests | Team | Documented in `SECURITY.md` and `tests/golden/scores.json` |
