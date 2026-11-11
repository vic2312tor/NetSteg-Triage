# Evaluation Protocol (T-015)

**Project:** NetSteg-Triage (Group 6) · **Owner:** Audrey Gideon (WS5) · **Due:** Fri 23 Oct 2026
**Status:** Draft for team review. **[PROPOSED]** = my suggestion, needs agreement. **[TO CONFIRM]** = needs an answer from the named teammate. Thresholds for H1 to H5 are in `metrics_signoff.md` (T-005) and are not repeated here.

> Citations marked **V** were checked against the publication's record while drafting (title, authors, venue). Citations marked **C** come from the proposal's reference list and must be checked against the original before submission (see Section 11).

---

## 1. Purpose and scope

This protocol states how every claim in the final report will be measured, so results cannot be shaped by what we see. It covers the five research questions and the processing-speed measurements in Section 7 of the proposal. The code that implements it is `netsteg.evaluation` (T-023); Section 10 maps each step to that code.

## 2. Data and splits

- **Unit of analysis:** one PNG image. **Group:** its `cover_id`, because a cover and all its stego versions are not independent observations.
- **Labels:** `label` = 0 for covers, 1 for stego, as recorded in the manifest (`docs/interfaces.md`, section 1).
- **Splits:** `train`, `val`, `test`, assigned **by cover**, so a cover and all its stego versions always share one split. The evaluation code refuses to run if this is violated. [CONTRIBUTING.md; Ker et al., 2013, C/V for the lab-versus-practice gap]
- **Proportions:** [TO CONFIRM: Natasha] The dry run uses 50% / 25% / 25% of covers. [PROPOSED]
- **Size of the validation set:** the 1% false-positive threshold is read from the clean validation images, so with N covers its resolution is 1/N. [PROPOSED] Aim for at least several hundred validation covers, and ideally 1,000 or more. [TO CONFIRM: Natasha]
- **Use of the test split:** touched once, for final numbers. All model selection, calibration and threshold setting use `train` and `val` only.
- **Sources:** BOSSbase covers are the primary source. A second, colour source is held out for RQ4. [Bas et al., 2011, C]

## 3. Operating point

- **Primary:** detection rate at a **1% false-positive rate**, the budget an investigator works within (proposal Section 7).
- **Secondary:** detection rate at 5% FPR.
- **How the threshold is set:** for each detector (each layer and the fused score), take the clean validation images, and choose the highest cut-off that flags at most 1% of them. An image is flagged when its score is **strictly greater** than the cut-off. The cut-off is then **frozen** and applied unchanged to the test split. [PROPOSED]
- Detectors are never compared at different thresholds on the test split.

## 4. Metrics

| Metric | Definition | Used for | Source |
|---|---|---|---|
| Detection rate (TPR) at 1% FPR | Share of stego images flagged at the frozen cut-off | Headline for RQ2, RQ3 | Proposal Section 7 |
| ROC-AUC | Probability a random stego image outscores a random cover | RQ2, RQ3, RQ4 | Fawcett (2006), C |
| Minimum average error P_E | Lowest average of false-alarm and missed-detection rates over all cut-offs | RQ2 | Standard steganalysis measure; confirm definition in Pevný et al. (2010), V |
| Byte-exact recovery rate | Share of manifest images whose carved SHA-256 equals the manifest SHA-256 | RQ1 | Proposal Section 7 |
| Share of stego found in top 1%, 5%, 10% | Of all stego images, the fraction ranked in that top slice | RQ5 | Proposal Section 7 |
| Precision at top k and PR-AUC | Of the flagged or top-ranked images, the fraction that are stego | RQ5 | Saito & Rehmsmeier (2015), V |
| Confusion matrix | Counts at the chosen operating threshold | All | Proposal Section 7 |

Accuracy on a balanced set is reported for comparison with other papers but is **never** the basis for a conclusion.

## 5. Prevalence protocol (RQ5)

Investigators meet stego images rarely, so the balanced test set overstates how clean a review list is. Saito and Rehmsmeier (2015, V) argue that precision-recall plots are more informative than ROC plots on imbalanced data, which is why RQ5 reports precision and PR-AUC.

1. Rebuild the test set at **1 stego per 100 images** and **1 per 1,000** by sampling stego and cover images with replacement. [Proposal Section 7]
2. Rank all images by score, and break tied scores **at random**. [PROPOSED] Ties must not favour either class: some detectors, such as the structural layer, produce only a few distinct values, and an unshuffled sort can inflate results.
3. Report the share of stego images found in the top 1%, 5% and 10%, and the precision of each slice.
4. Repeat the resampling many times (50 in the code) and report the mean, with an interval from resampling covers (Section 6).

## 6. Statistical protocol

- **Confidence intervals:** 1,000 bootstrap resamples, 95% percentile interval. [Proposal Section 7; Efron & Tibshirani, 1993, C]
- **Resample covers, not images.** Each resample draws `cover_id` groups with replacement and keeps all images in a drawn group, because stego versions of one cover are correlated. [PROPOSED]
- **Comparing detectors (RQ3):** the **exact McNemar test** on paired correctness (right or wrong at the frozen threshold) for the fused score versus the best single layer. Dietterich (1998, V) compared statistical tests for classifier comparison, and McNemar's test is the one the proposal adopts because detectors are evaluated once on a fixed test set. Confirm the paper's conclusion about its error rate before quoting it. The "best single layer" is chosen on `val`, never on `test`.
- **Effect sizes:** a p-value is always accompanied by the difference in detection rate and its 95% interval.
- **Significance level:** 0.05 for headline comparisons. [PROPOSED]
- **Many conditions:** results for individual embedding methods and payload rates are **exploratory** and reported with intervals, not used for claims. If any are claimed, apply a multiple-comparison correction such as Holm. [PROPOSED]

## 7. Protocol by research question

| RQ | Data and comparison | Procedure | Outputs |
|---|---|---|---|
| **RQ1** Carving | Manifest images versus recovered artifacts, per protocol and per impairment level. Compare with signature-only carving, and with NetworkMiner and Zeek (Tier 3) | Match carved SHA-256 to manifest SHA-256; count complete, truncated and corrupt | Recovery rate with Wilson interval; table by method |
| **RQ2** Features | Test split, each embedding method and payload rate, each feature set (first-order, SPAM) | Frozen threshold per feature set; AUC, detection rate at 1% and 5% FPR, P_E | Table by method and payload; ROC curves |
| **RQ3** Layers | Test split; each layer alone versus fused | McNemar plus difference of detection rates with a cover-bootstrap interval | Comparison table; ROC overlay |
| **RQ4** Mismatch | Train on one source and test on another, and the reverse | Same metrics; report the drop in AUC with its interval | Drop table |
| **RQ5** Workload | Test split resampled to 1:100 and 1:1,000 | Section 5 | Top-k table; precision curve |
| **Speed** | Fixed PCAP and image sets on a stated laptop CPU | Time each stage over repeated runs | Seconds per 100 MB; ms per image per layer |

## 8. Validity safeguards

1. **No leakage:** pair-aware splits, checked by code (Section 2).
2. **Test set used once**; thresholds and the best single layer come from `val` only.
3. **Reproducibility:** fixed and logged seeds; tool versions (Python, tshark, scikit-learn, and the evaluation libraries) recorded with every run; SHA-256 of every input file recorded in the results file. [CONTRIBUTING.md]
4. **Lab versus practice:** results on laboratory-made stego may not transfer to real traffic. State this wherever results are summarised. [Ker et al., 2013]
5. **Hand inspection:** review false positives by image type and misses by payload rate to explain why they failed. Review at least [TO CONFIRM: team agrees a sample size, for example 30 per error class]. [Proposal Section 7]
6. **Honest reporting:** a result that misses its target is reported as fully as one that meets it.

## 9. Reporting

Feeds T-035, T-037 and T-041: per-layer metrics table, breakdown by method and payload, recovery table, ROC figure with the 1% budget marked, the prevalence table, and the H1 to H5 outcome table. Every table and figure is regenerated by one command, so nothing is typed by hand.

## 10. Where each step lives in code

| Protocol step | Module |
|---|---|
| Load and validate records, split-leakage check | `netsteg.evaluation.io` |
| Frozen threshold, detection rate, AUC, cover-bootstrap, McNemar, prevalence | `netsteg.evaluation.metrics` |
| Decision rules for H1 to H5 | `netsteg.evaluation.hypotheses` |
| Full run and results files | `netsteg.evaluation.run`, `python -m netsteg.evaluation` |

## 11. Limitations and open decisions

**Limitations.** Simulated embedding is not real malware. Traffic is generated, not captured in the wild. Only plain HTTP (and the protocols the team adds) is evaluated. Detection at low payload is expected to be near chance, and that is a finding, not a failure.

**Decisions needed from the team:** split proportions and sizes (Natasha); the impairment labels for H1 and a signature-only baseline run (Natasha, Victor); that per-layer scores are saved, not only the fused score (Owen, Shiella); the manual-review sample size (all).

## 12. References and verification status

| Reference | Status |
|---|---|
| Pevný, T., Bas, P., & Fridrich, J. (2010). Steganalysis by subtractive pixel adjacency matrix. *IEEE Transactions on Information Forensics and Security, 5*(2), 215–224. | **V** |
| Saito, T., & Rehmsmeier, M. (2015). The precision-recall plot is more informative than the ROC plot when evaluating binary classifiers on imbalanced datasets. *PLOS ONE, 10*(3), e0118432. | **V** |
| Dietterich, T. G. (1998). Approximate statistical tests for comparing supervised classification learning algorithms. *Neural Computation, 10*(7), 1895–1924. | **V** |
| Ker, A. D., Bas, P., Böhme, R., Cogranne, R., Craver, S., Filler, T., Fridrich, J., & Pevný, T. (2013). Moving steganography and steganalysis from the laboratory into the real world. *Proceedings of the ACM IH&MMSec*, 45–58. | **V** |
| Bas, P., Filler, T., & Pevný, T. (2011). "Break our steganographic system": The ins and outs of organizing BOSS. *Information Hiding (IH 2011)*, LNCS 6958, 59–70. | C |
| Fawcett, T. (2006). An introduction to ROC analysis. *Pattern Recognition Letters, 27*(8), 861–874. | C |
| Efron, B., & Tibshirani, R. J. (1993). *An introduction to the bootstrap.* Chapman & Hall. | C |

Before submission, open each **C** item, confirm the details above, and check that the specific claim made about it in this document is what the source actually says.
