# Data

The raw dataset is **not committed** (see `.gitignore`).

## Primary dataset: CIC-MalMem-2022

- Source: Canadian Institute for Cybersecurity, University of New Brunswick (Carrier et al., ICISSP 2022).
- ~58,596 records (29,298 benign / 29,298 malicious). Malicious = ransomware, spyware, Trojan, five families each.
- Ransomware families: Conti, Maze, Pysa, Ako, Shade (~9,791 records).
- ~55 numeric memory/process features from VolMemLyzer. No file-system behaviour features.

## How to get it

1. Download from the official CIC dataset page (search "CIC-MalMem-2022").
2. Place the CSV in `data/raw/`.
3. Check the filename and column names against `ml/config.yaml`. They are marked UNVERIFIED until Phase 1.

Check the dataset licence before redistributing anything. `data/sample/` stays empty until that is confirmed.

## Safety

This project only uses pre-extracted numeric features. It never downloads, builds or runs malware.
