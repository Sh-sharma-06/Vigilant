# Vigilant

Vigilant inspects machine learning artifacts before they are loaded. The CLI
can combine static inspection with a restricted Docker run for eligible
Pickle-family artifacts. A successful static result reports what the scanner
found within the supported checks.

## Offline quick start

Use Python 3.10 or newer. The commands below use the standard library and work
without Docker or network access. Use `python3` where that is the name of your
Python executable.

    python scripts/make_demo_files.py demo-files
    python vigilant.py scan demo-files --static-only

The SafeTensors and plain Pickle files should return `BENIGN` for the static
checks. The unrecognized file should return `SUSPICIOUS`. The directory scan
exits with status 1 because it includes a file that needs review. Add `--json`
for the full report. Exit status 2 means a malicious finding and 3 means a
scan failure. Static-only runs bypass the verdict cache.

## Local dashboard

From the repository root, start the Next.js dev server with Bun:

    cd frontend
    bun install --frozen-lockfile
    bun run next dev --hostname 127.0.0.1

Open `http://127.0.0.1:3000` and choose the guest demo. Upload the generated
SafeTensors or plain Pickle file for a real static inspection. The dashboard
accepts files up to 16 MiB. It also has clearly marked sample replays with
illustrative telemetry. The repository preview lists metadata, and the
enterprise API screen looks up existing records.

The server uses `python` on Windows and `python3` elsewhere. Set
`VIGILANT_PYTHON` before starting it if you use a different executable.

## Sandbox and evaluation

With a working Docker installation, the CLI can run the harmless generated
checkpoint through its sandbox:

    docker info
    python vigilant.py scan demo-files/02-checkpoint.pkl --no-cache

The CLI uses `python:3.12-slim` by default and may need to pull it once.
The dashboard performs static inspection only.

The checked-in CSVs under `results/` are historical results. The offline demo
files are smoke-test fixtures. For a comparison, use a separately labeled
holdout set and report verdict changes, false positives, inconclusive scans,
and latency for the same files across both CLI modes.

    python benchmark_harness.py path/to/holdout-labels.csv vigilant

The input CSV has `file,label,category` columns and uses `benign` or
`malicious` as its labels. The harness runs the public CLI once per mode,
bypasses its verdict cache, and writes raw results and a summary to the working
directory. Coverage reports how many scans produced a verdict. Detection rates
and median runtime are calculated over completed scans.
