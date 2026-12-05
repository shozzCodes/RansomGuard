# Phase 1 — Data audit (CIC-MalMem-2022, file `malmem.csv`)

Generated with `python -m ml.audit` (raw output in `docs/data_audit_raw.json`).

## Shape and schema
- 58,058 rows x 57 columns = `Category` + 55 numeric features + `Class`.
- 40 integer and 15 float feature columns. No missing values. No negative values. No non-numeric entries.
- No identifier-like feature columns.
- 3 constant columns to drop: `pslist.nprocs64bit`, `handles.nport`, `svcscan.interactive_process_services`.

## Differences from the paper (§4.2) — paper's numbers are not exact for this file
| Item | Paper | This file |
|---|---|---|
| Total rows | 58,596 | **58,058** (538 fewer) |
| Benign | 29,298 | **29,227** |
| Malicious | 29,298 | **28,831** |
| Ransomware | ~9,791 | **9,529** |
| Features | ~55 | **55** (matches) |
Likely a different release/cleaning of the public CSV. All later numbers use this file. The README must say so.

## Labels
- `Class` has only two values: `Benign` / `Malware`. It does **not** identify ransomware.
- The ransomware label must come from `Category` (type prefix = `Ransomware`).
- `Category` format: `Benign`, or `<Type>-<Family>-<executable id>-<run>.raw`. All 58,058 values parse; none unparsed.
- Class vs Category type is fully consistent (every Ransomware/Spyware/Trojan row is `Malware`; no conflicts).

## Ransomware families (rows / distinct executables)
| Family | Rows | Executables |
|---|---|---|
| Ako | 2,000 | 200 |
| Conti | 1,988 | 200 |
| Maze | 1,754 | 176 |
| Pysa | 1,659 | 192 |
| Shade | 2,128 | 229 |
| **Total** | **9,529** | **997** |

Benign-vs-Ransomware task: 29,227 vs 9,529 (about 3.07 : 1) -> class weights needed, as the paper expects.

## Leakage findings (the important part)
1. **An executable id exists for malware.** Each malware executable contributes about 10 memory dumps (mean 9.99, max 20). A random row split would put dumps of the same executable in both train and test. **Group by executable id.** (Answers the open question from the plan.)
2. **Benign rows have no executable id.** They are 29,227 contiguous rows at the top of the file. Grouping benign by executable is impossible. Options for the benign side: (a) stratified row split and state this limitation; (b) contiguous-block grouping by row order, assuming adjacent rows come from the same capture session (unverified assumption). **Needs user decision.**
3. **19 executable ids appear under more than one family.** Group by executable id (not by family+id), and decide how to treat these (keep grouped together; flagged in the model card).
4. **35 exact duplicate feature rows** (6 ransomware, 11 Trojan, 18 spyware, 0 benign). Drop before splitting. No duplicate rows carry conflicting labels.
5. 36 benign rows repeat on 8 key features, a hint of near-duplicates among benign rows. Check again after the split design is chosen.

## Consequences for later phases
- Family hold-out (leave-one-family-out) is feasible: 5 ransomware families with 176-229 executables each.
- The headline protocol is: split by executable id for malware; benign handled per decision above; report in `model_card.json` which grouping was used.
- Oversampling of benign (paper §4.2 limitation ii) cannot be confirmed or ruled out from this file alone.

## Open decisions
1. Benign grouping strategy (a vs b above).
2. Treatment of the 19 cross-family executable ids.
