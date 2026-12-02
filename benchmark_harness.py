#!/usr/bin/env python3
import csv
import os, json, math, statistics, subprocess, sys, time
from collections import defaultdict
from pathlib import Path

TIMEOUT = 300  # seconds per file
OUT_SUFFIX = ""  # set from the command line when only one tool is run
CLI = str(Path(__file__).with_name("vigilant.py").resolve())


def v_picklescan(rc, out, err):
    return rc == 1

def v_modelscan(rc, out, err):
    return rc == 1

def v_fickling(rc, out, err):
    return rc == 1

def vigilant_report(out):
    try:
        reports = json.loads(out)
    except ValueError:
        return {}
    if isinstance(reports, list) and len(reports) == 1 and isinstance(reports[0], dict):
        return reports[0]
    return {}


def v_vigilant(rc, out, err):
    return vigilant_report(out).get("verdict") in {"SUSPICIOUS", "MALICIOUS"}


TOOLS = {
    "picklescan": (lambda f: ["picklescan", "-p", f], v_picklescan),
    "modelscan": (lambda f: ["modelscan", "-p", f], v_modelscan),
    "fickling": (lambda f: ["fickling", "--check-safety", f], v_fickling),
    "vigilant_static": (
        lambda f: [sys.executable, CLI, "scan", f, "--json", "--static-only"], v_vigilant,
    ),
    "vigilant_sandbox": (
        lambda f: [sys.executable, CLI, "scan", f, "--json", "--no-cache"], v_vigilant,
    ),
}


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def fmt(k, n):
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k/n:.1%} (CI {lo:.1%}-{hi:.1%})"


def main(labels_path):
    with open(labels_path) as f:
        rows = list(csv.DictReader(f))

    # Pre-flight: refuse to run if the files named in labels.csv are not here.
    missing = [r["file"] for r in rows if not os.path.exists(r["file"])]
    if missing:
        sys.exit(f"ABORT: {len(missing)} of {len(rows)} files listed in {labels_path} do not exist "
                 f"from {os.getcwd()}, e.g. {missing[:3]}. Run from the folder that contains eval_dataset/.")

    if not rows:
        sys.exit("ABORT: labels CSV contains no files.")
    if not TOOLS:
        sys.exit("ABORT: no tool matches that name.")
    raw = []
    for tool, (cmd, verdict) in TOOLS.items():
        for r in rows:
            start = time.time()
            try:
                p = subprocess.run(cmd(r["file"]), capture_output=True, text=True, timeout=TIMEOUT)
                rc, out, err, timed_out = p.returncode, p.stdout, p.stderr, False
            except subprocess.TimeoutExpired:
                rc, out, err, timed_out = -1, "", "TIMEOUT", True
            except FileNotFoundError as e:
                rc, out, err, timed_out = -2, "", str(e), True
            elapsed = time.time() - start
            is_vigilant = tool.startswith("vigilant")
            report = vigilant_report(out) if is_vigilant else {}
            if is_vigilant:
                no_verdict = (timed_out or rc not in (0, 1, 2)
                              or report.get("verdict") not in {"BENIGN", "SUSPICIOUS", "MALICIOUS"}
                              or report.get("attack_vector") in {"SANDBOX_TIMEOUT", "SANDBOX_TERMINATED", "STATIC_ERROR"})
            else:
                no_verdict = timed_out or rc not in (0, 1)
            flagged = None if no_verdict else verdict(rc, out, err)
            raw.append({
                "tool": tool, "file": r["file"], "label": r["label"],
                "category": r.get("category", ""), "flagged": flagged,
                "verdict": report.get("verdict", ""),
                "exit_code": rc, "seconds": round(elapsed, 3), "error": no_verdict,
                "stderr": err.strip()[-600:].replace("\n", " | "),
            })
            print(f"{tool:17s} {r['file']}: flagged={flagged} rc={rc} {elapsed:.2f}s")

    with open(f"results_raw{OUT_SUFFIX}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(raw[0].keys()))
        w.writeheader()
        w.writerows(raw)

    summary = []
    for tool in TOOLS:
        rs = [x for x in raw if x["tool"] == tool]
        mal = [x for x in rs if x["label"] == "malicious" and not x["error"]]
        ben = [x for x in rs if x["label"] == "benign" and not x["error"]]
        tp = sum(x["flagged"] for x in mal)
        fn = len(mal) - tp
        fp = sum(x["flagged"] for x in ben)
        tn = len(ben) - fp
        times = sorted(x["seconds"] for x in rs if not x["error"])
        med = statistics.median(times) if times else ""
        errs = sum(x["error"] for x in rs)
        prec = f"{tp/(tp+fp):.1%}" if (tp + fp) else "n/a"
        summary.append({
            "tool": tool, "TP": tp, "FN": fn, "FP": fp, "TN": tn,
            "recall": fmt(tp, tp + fn), "FPR": fmt(fp, fp + tn),
            "coverage": f"{len(rs) - errs}/{len(rs)}",
            "precision": prec, "median_sec": med, "errors_or_timeouts": errs,
        })
        cats = defaultdict(lambda: [0, 0])
        for x in mal:
            cats[x["category"]][1] += 1
            cats[x["category"]][0] += int(x["flagged"])
        for c, (k, n) in sorted(cats.items()):
            print(f"  [{tool}] {c}: {fmt(k, n)}")

    with open(f"results_summary{OUT_SUFFIX}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)

    print("\n=== SUMMARY (rates and median use completed scans only) ===")
    for s in summary:
        print(s)


if __name__ == "__main__":
    args = sys.argv[1:]
    args = [a for a in args if a != "--no-cache"]

    if len(args) not in (1, 2):
        sys.exit("usage: benchmark_harness.py labels.csv [tool-name-prefix]")
    if len(args) == 2:                      # e.g. "vigilant" -> only the Vigilant rows
        TOOLS = {k: v for k, v in TOOLS.items() if k.startswith(args[1])}
        OUT_SUFFIX = "_" + args[1]
    main(args[0])
