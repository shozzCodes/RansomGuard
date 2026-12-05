# Phase 3 — Baseline findings (INTERNAL, not shown in the product)

Reproduce: `python -m ml.train && python -m ml.aggregate && python -m ml.sanity`.
Protocol: 5 seeds (each seed re-draws the grouped split), balanced class weights, hyperparameters by
validation average precision, threshold = highest validation recall with validation FPR <= 1%
(the 1% target is an assumption in `ml/config.yaml`), test set scored once. Mean ± std over seeds.

| Model | Recall | FPR | F1 | PR-AUC |
|---|---|---|---|---|
| Logistic Regression | 0.9996 ± 0.0006 | 0.0005 ± 0.0002 | 0.9990 | 1.0000 |
| Decision Tree | 0.9986 ± 0.0018 | 0.0001 ± 0.0001 | 0.9992 | 0.9987 |
| Random Forest | 0.9997 ± 0.0004 | 0.0003 ± 0.0003 | 0.9994 | 1.0000 |
| SVM (RBF) | 0.9992 ± 0.0009 | 0.0001 ± 0.0001 | 0.9994 | 1.0000 |

## Reading these numbers honestly
These are near-perfect even for a linear model. That points to an easy separation in this dataset, not to
a solved problem. Evidence from `artifacts/sanity.json` (seed 0):

1. **No gross leakage found.** Training on shuffled labels gives test AUC 0.47 on average for Logistic
   Regression (20 repeats, range 0.19-0.73, high variance because the true signal is very strong) and 0.55 for
   Random Forest (5 repeats, 0.54-0.57; slightly above chance, not investigated further). A leaking pipeline
   would score near 1.0. Unit tests and deliberate-bug checks cover the split and train-only fitting.
2. **Single features already separate the classes.** 7 features reach AUC >= 0.99 alone and 20 reach >= 0.95
   (top: `dlllist.avg_dlls_per_proc` 0.999, `svcscan.nservices` 0.997, `svcscan.shared_process_services`
   0.996, `svcscan.kernel_drivers` 0.996, `handles.nsection` 0.994). Differences this large in basic system
   state are consistent with benign and malware captures coming from different VM setups. This cannot be
   confirmed from the file alone.
3. **Unseen families are detected too.** Holding out each ransomware family in turn gives recall 0.993-1.000
   at FPR <= 0.0002 (Logistic Regression and Random Forest, seed 0). Within this dataset the model
   generalises across families. That does **not** show it generalises to other machines.
4. **The model is not ransomware-specific.** Models trained on Benign vs Ransomware, never shown spyware or
   Trojans, flag 97.6-99.6% of spyware and Trojan rows as ransomware (Logistic Regression: 0.976 / 0.993,
   Random Forest: 0.988 / 0.996). It detects a "malware-like memory profile", not ransomware behaviour.

## Consequences for the product
- Verdict wording "Likely ransomware" is not justified by the current model. See `CLAUDE.md` open decision 4.
- Real-world performance on memory captured elsewhere is unknown and probably much lower. No accuracy
  claims in UI or README; keep the dataset caveat on the model information screen.
- Add an input-range check (flag features far outside the training range) to the product (Phase 4/5).
- Phase 4 should test whether ransomware can be separated from other malware (3-class spike) before the
  verdict wording is final.

---

# Phase 4 additions (INTERNAL)

## ANN
Implemented in NumPy (TensorFlow/PyTorch cannot be installed in the build environment). Same architecture
and training settings as paper Table 3 (128-64-32, dropout, Adam 0.001, batch 256, early stopping patience
10 on validation loss). Backprop is verified against numerical gradients in `ml/tests/test_ann.py`.
Result over 5 seeds: recall 0.9992 ± 0.0019, FPR 0.0000, same protocol as the baselines.

## Family hold-out gate (5 families x 3 seeds, full protocol per fold)
Declared in `ml/config.yaml` before running: mean recall >= 0.99, worst >= 0.98, mean FPR <= 0.01.
| Model | Mean recall | Worst fold | Mean FPR | Gate |
|---|---|---|---|---|
| Logistic Regression | 0.9980 | 0.9930 | 0.0014 | pass |
| Decision Tree | 0.9968 | 0.9818 | 0.0001 | pass |
| Random Forest | 0.9959 | 0.9855 | 0.0002 | pass |
| SVM (RBF) | 0.9969 | 0.9875 | 0.0001 | pass |
| ANN | 0.9975 | 0.9905 | 0.0000 | pass |

## Model selection (rule declared in config)
Gate -> mean validation average precision -> ties within 0.002 broken by interpretability. All five
models are within 0.002 (0.9990-1.0000), so the data cannot separate them. **Logistic Regression wins the
tie-break.** Practical reasons it also suits the product: exact per-feature contributions for every
verdict, trivial JSON export (no pickle, no ML runtime), deterministic and fast. The ANN stays available
for comparison and is not worse in any measured way, it simply loses a tie-break.

## 3-class feasibility (Benign / Ransomware / Other malware), criteria fixed in advance
| | Logistic Regression | Random Forest | Needed |
|---|---|---|---|
| Ransomware-vs-other AUC | 0.643 | 0.831 | >= 0.95 |
| Ransomware recall | 0.612 | 0.634 | >= 0.95 |
| Other malware called ransomware | 0.425 | 0.151 | <= 0.05 |
| Unseen other family called ransomware (mean / worst) | 0.503 / 0.673 | 0.282 / 0.703 | <= 0.10 / 0.25 |
**Not feasible** (all four criteria failed for both models; default hyperparameters, so a heavily tuned
model might do somewhat better, but the gap to the bar is large). Benign-vs-malware stays easy in the same
experiment. Decision: Option A, verdicts say "malware-like profile".

## Product bundle (`artifacts/model/`, contract in `docs/model_bundle.md`)
Seed-0 logistic model. Thresholds on the logit scale, chosen on validation: malware-like >= 1.846
(FPR <= 1%), review band from -6.833 (most sensitive threshold with validation FPR <= 2%, an alert-volume
assumption). On the seed-0 test split: recall 1.000, FPR 0.0002; the review band holds 90 test rows, all
benign, 0 malware-like (in this dataset the classes separate cleanly, so review mainly catches odd benign
rows). These numbers are internal and must not be displayed without the known limitations.
