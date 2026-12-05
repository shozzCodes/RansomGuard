# Model bundle contract (`artifacts/model/`)

The backend loads **only** this directory. All files are JSON; no pickle, no ML framework required.

| File | Content |
|---|---|
| `manifest.json` | sha256 of the three files below. The backend must verify on startup and fail closed (`/ready` = false). |
| `model.json` | `feature_columns` (55 raw columns, canonical order), `used_idx` (51 used), `scaler_mean`, `scaler_scale`, `coef`, `intercept` |
| `reference_stats.json` | per raw feature: `min`, `max`, `p0_1`, `p99_9`, `benign_median`, `benign_mad` (training data) |
| `model_card.json` | version, thresholds, verdict labels, input contract, training info, selection + gate results, known limitations, internal evaluation (internal only) |

## Scoring
1. Input must contain exactly the 55 `feature_columns` (any order), finite numbers. Optional `sample_id`;
   `Category`/`Class` are ignored with a notice and never used.
2. `z = (x[used_idx] - scaler_mean) / scaler_scale`
3. `logit = z . coef + intercept`; `probability = sigmoid(logit)`
4. Verdict from the logit: `>= malware_like_logit` -> "Malware-like profile";
   `>= review_logit` -> "Needs review"; otherwise "No malware indicators found".
5. Explanation: `contribution_i = z_i * coef_i` (log-odds). Contributions + intercept = logit exactly.
   Show the top positive contributors with the value and the benign median.
6. Input-range warning: any feature outside `[min, max]` of the training data (`reference_stats`).
   Policy for how many such features trigger a warning is decided in Phase 5.

Reference implementation: `ml/bundle.py` (`LinearScorer`). The backend re-implements it and must
match it numerically (tests compare against the reference to 1e-9).

Regenerate: `make bundle` (hold-out gate -> selection -> export).
