"""Try the running RansomGuard API end to end (needs `python tasks.py api` running in another window).

    python scripts/try_api.py                       # setup/login, score two sample records, security checks
    python scripts/try_api.py --csv data/raw/malmem.csv --n 10   # also score real dataset rows

Uses only httpx (installed by requirements-dev.txt). Nothing here sends your password anywhere but the server.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import json
import random
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "artifacts" / "model"


def sample_records() -> dict[str, dict]:
    """Two synthetic-but-valid records built from the model bundle's own reference stats."""
    model = json.loads((BUNDLE / "model.json").read_text())
    ref = json.loads((BUNDLE / "reference_stats.json").read_text())["features"]
    cols = model["feature_columns"]
    benign = {c: ref[c]["benign_median"] for c in cols}
    extreme = dict(benign)
    for j, coef in zip(model["used_idx"], model["coef"], strict=True):
        extreme[cols[j]] = ref[cols[j]]["max"] if coef > 0 else ref[cols[j]]["min"]
    return {"typical benign (training median)": benign, "extreme malware-like (training extremes)": extreme}


def dataset_rows(path: str, n: int) -> list[tuple[str, dict]]:
    """n random rows per class from the real CSV. NOTE: some may be training rows: a demo, not a test."""
    rows = {"Benign": [], "Ransomware": []}
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            kind = "Benign" if r["Category"] == "Benign" else "Ransomware" if r["Category"].startswith("Ransomware") else None
            if kind:
                rows[kind].append(r)
    random.seed(1)
    out = []
    for kind, lst in rows.items():
        for r in random.sample(lst, min(n, len(lst))):
            out.append((f"{kind} row ({r['Category'][:40]})", {k: float(v) for k, v in r.items() if k not in ("Category", "Class")}))
    return out


def batch_csv_bytes(records: list[dict], bad_rows: int = 1) -> bytes:
    """A batch CSV (sample_id + the 55 feature columns). `bad_rows` rows get a broken value on purpose."""
    cols = json.loads((BUNDLE / "model.json").read_text())["feature_columns"]
    lines = [",".join(["sample_id", *cols])]
    for i, rec in enumerate(records):
        cells = [f"{rec[c]!r}" for c in cols]
        lines.append(",".join([f"row-{i + 1}", *cells]))
    for j in range(bad_rows):  # shows that one bad row is reported but does not stop the batch
        cells = [f"{records[0][c]!r}" for c in cols]
        cells[0] = "not-a-number"
        lines.append(",".join([f"broken-{j + 1}", *cells]))
    return ("\n".join(lines) + "\n").encode()


def show(title: str, resp: httpx.Response) -> dict:
    d = resp.json()
    if resp.status_code != 201:
        print(f"  {title}\n    FAILED {resp.status_code}: {d.get('error', {}).get('code')} - {d.get('error', {}).get('message')}")
        return {"id": None}
    v, s = d["verdict"]["label"], d["score"]["probability"]
    ex = d["explanation"]
    why = "; ".join(
        f"{e['label']} is {e['direction']} than typical ({e['value']:.4g} vs {e['benign_typical']:.4g})"
        for e in ex["raises_score"][:3]
    )
    print(f"  {title}\n    verdict: {v}   probability: {s:.4f}   unusual input: {d['input']['unusual']}")
    print(f"    {ex['summary']}")
    if why:
        print(f"    what raised it: {why}")
    return d


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--username", default="admin")
    ap.add_argument("--csv")
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--batch", action="store_true", help="also try batch upload, reports and the dashboard")
    a = ap.parse_args()
    if a.csv and not Path(a.csv).is_file():
        print(f"Dataset not found: {a.csv}\nPut CIC-MalMem-2022 there (see data/README.md) or run without --csv.")
        return 2
    c = httpx.Client(base_url=a.base + "/api/v1", timeout=30)

    print("1) health and readiness")
    print("  ", c.get("/health").json(), c.get("/ready").json())
    if not c.get("/ready").json().get("ready"):
        print("  The server is not ready (model bundle or database problem). Stop here.")
        return 1

    print("2) account")
    if c.get("/auth/status").json()["setup_required"]:
        pw = getpass.getpass("  First run: choose an admin password (12+ characters): ")
        r = c.post("/auth/setup", json={"username": a.username, "password": pw})
        print("  setup:", r.status_code, r.json() if r.status_code != 201 else "created")
        if r.status_code != 201:
            return 1
    else:
        pw = getpass.getpass(f"  Password for '{a.username}': ")
    r = c.post("/auth/login", json={"username": a.username, "password": pw})
    if r.status_code != 200:
        print("  login failed:", r.status_code, r.json()["error"]["message"])
        return 1
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    print("  logged in; session cookie set:", [k for k in c.cookies.keys()])

    info = c.get("/model").json()
    print(f"3) model {info['version']}: {', '.join(info['verdict_labels'].values())}")

    print("4) scoring sample records")
    created = []
    for title, rec in sample_records().items():
        resp = c.post("/scans", json={"features": rec, "sample_id": "demo"}, headers=csrf)
        sid = show(title, resp)["id"]
        created.append(sid) if sid else None
    if a.csv:
        print(f"5) scoring {a.n} real Benign + {a.n} real Ransomware rows from {a.csv}")
        tally: dict[str, dict[str, int]] = {}
        for title, rec in dataset_rows(a.csv, a.n):
            resp = c.post("/scans", json={"features": rec}, headers=csrf)
            d = resp.json()
            if resp.status_code != 201:
                print("  FAILED", resp.status_code, d.get("error", {}).get("code"))
                continue
            created.append(d["id"])
            kind = title.split(" ")[0]
            tally.setdefault(kind, {}).setdefault(d["verdict"]["label"], 0)
            tally[kind][d["verdict"]["label"]] += 1
        for kind, t in tally.items():
            print(f"  {kind}: {t}")

    print("6) security checks (each line should say OK)")
    checks = [
        ("no CSRF token is refused (403)", c.post("/scans", json={"features": {}}).status_code == 403),
        ("wrong CSRF token is refused (403)", c.post("/scans", json={"features": {}}, headers={"X-CSRF-Token": "x"}).status_code == 403),
        ("missing columns are refused with a list (400)", (lambda r: r.status_code == 400 and r.json()["error"]["code"] == "invalid_columns")(c.post("/scans", json={"features": {"pslist.nproc": 1}}, headers=csrf))),
        ("text instead of a number is refused (400)", (lambda r: r.status_code == 400 and "SECRET" not in r.text)(c.post("/scans", json={"features": {**sample_records()["typical benign (training median)"], "pslist.nproc": "SECRET"}}, headers=csrf))),
        ("security headers present", "content-security-policy" in c.get("/health").headers and "x-request-id" in c.get("/health").headers),
        ("a fresh client without a cookie is refused (401)", httpx.get(a.base + "/api/v1/model").status_code == 401),
    ]
    ok = True
    for name, passed in checks:
        print(f"  {'OK  ' if passed else 'FAIL'} {name}")
        ok &= passed

    if a.batch:
        print("7) batch upload")
        recs = list(sample_records().values())
        if a.csv:
            recs = [r for _, r in dataset_rows(a.csv, a.n)]
        resp = c.post("/batches", files={"file": ("demo-batch.csv", batch_csv_bytes(recs), "text/csv")}, headers=csrf)
        if resp.status_code != 202:
            print("  upload failed:", resp.status_code, resp.json()["error"]["code"], resp.json()["error"]["message"])
            ok = False
        else:
            bid = resp.json()["id"]
            b = resp.json()
            while b["status"] in ("queued", "running", "cancelling"):
                time.sleep(0.3)
                b = c.get(f"/batches/{bid}").json()
                print(f"  {b['status']:9s} {b['progress'] * 100:5.1f}%")
            print(f"  finished: {b['status']}, scored {b['rows']['scored']}, failed {b['rows']['failed']}, verdicts {b['counts']}")
            errs = c.get(f"/batches/{bid}/errors").json()["items"]
            print("  row problems reported:", [(e["line"], e["code"]) for e in errs])
            out = ROOT / "reports_demo"
            out.mkdir(exist_ok=True)
            for ext in ("pdf", "csv"):
                r = c.get(f"/reports/batches/{bid}.{ext}")
                (out / f"batch-{bid[:8]}.{ext}").write_bytes(r.content)
                print(f"  saved {ext.upper()} report ({r.status_code}, {len(r.content)} bytes) -> {out / f'batch-{bid[:8]}.{ext}'}")
            sc = c.get("/scans", params={"batch_id": bid, "limit": 1}).json()
            print("  history shows", sc["total"], "scans from this batch")
            dash = c.get("/dashboard/summary").json()
            print("  dashboard: all-time scans", dash["totals"]["all_time"], "| flagged rate", dash["flagged_rate"])
            c.delete(f"/batches/{bid}", headers=csrf)
            ok &= b["status"] == "completed" and b["rows"]["failed"] == 1

    print("8) clean up")
    for sid in created:
        c.delete(f"/scans/{sid}", headers=csrf)
    print("  deleted", len(created), "demo scans; logging out:", c.post("/auth/logout", headers=csrf).status_code)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
