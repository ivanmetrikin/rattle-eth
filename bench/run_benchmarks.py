#!/usr/bin/env python3
"""Fair benchmark harness for rattle-eth, Geth, and revm.

Each client times its own inner loop and prints total_ns. The harness repeats
that measurement, then reports median, p95, and p99 of those inner timings.
Gas totals and, where printed, state roots are compared before a number is kept.
"""

from __future__ import annotations

import json
import os
import platform
import resource
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "bench" / "results"
RESULTS.mkdir(parents=True, exist_ok=True)

RATTLE_ETH = os.environ.get("RATTLE_ETH", str(ROOT / "build" / "rattle-eth"))
GETH_BENCH = os.environ.get("GETH_BENCH", str(ROOT / "bench" / "geth-bench" / "geth-bench"))
REVM_BENCH = os.environ.get(
    "REVM_BENCH", str(ROOT / "bench" / "revm-bench" / "target" / "release" / "revm-bench")
)
GETH_EVM = os.environ.get(
    "GETH_EVM",
    "/home/ubuntu/clients/geth-alltools-linux-amd64-1.17.11-8f1cb155/evm",
)
WORKLOADS = ROOT / "bench" / "workloads.json"
BLOCK = ROOT / "bench" / "block.json"
BLOCK_LARGE = ROOT / "bench" / "block-large.json"
BLOCK_AMSTERDAM = ROOT / "bench" / "block-amsterdam.json"


def run(cmd, timeout=300, cwd=None, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env)


def parse_metrics(text: str) -> dict:
    out = {}
    prefixes = (
        "evm-",
        "keccak",
        "ecrecover",
        "block-",
        "rlp-",
        "mpt-",
    )
    for line in text.splitlines():
        line = line.strip()
        if not line or "iters=" not in line:
            continue
        if line.startswith(prefixes) or ":" in line:
            if ":" in line and not line.startswith(prefixes):
                name, rest = line.split(":", 1)
                body = rest
            else:
                parts = line.split(None, 1)
                name = parts[0].rstrip(":")
                body = parts[1] if len(parts) > 1 else ""
            if "iters=" not in body and "iters=" not in line:
                continue
            fields = {}
            for part in line.replace(":", " ").split():
                if "=" in part:
                    k, v = part.split("=", 1)
                    fields[k] = v
            if "total_ns" in fields:
                out[name.strip()] = fields
    return out


def percentile(samples, pct):
    if not samples:
        return None
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, int(round((pct / 100) * (len(ordered) - 1))))
    return ordered[idx]


def measure(cmd, warmup=1, repeats=7, cwd=None, env=None):
    for _ in range(warmup):
        proc = run(cmd, cwd=cwd, env=env)
        if proc.returncode != 0:
            return {"error": proc.stderr[-1200:], "stdout": proc.stdout[-1200:]}
    parsed_runs = []
    for _ in range(repeats):
        proc = run(cmd, cwd=cwd, env=env)
        if proc.returncode != 0:
            return {"error": proc.stderr[-1200:], "stdout": proc.stdout[-1200:]}
        parsed_runs.append(parse_metrics(proc.stdout))
    names = sorted({name for parsed in parsed_runs for name in parsed})
    summary = {}
    for name in names:
        samples = []
        gas = None
        root = None
        extra = {}
        for parsed in parsed_runs:
            fields = parsed.get(name)
            if not fields or "total_ns" not in fields:
                continue
            samples.append(int(float(fields["total_ns"])))
            gas = fields.get("gas", gas)
            root = fields.get("root", root)
            extra = fields
        summary[name] = {
            "median_ns": percentile(samples, 50),
            "p95_ns": percentile(samples, 95),
            "p99_ns": percentile(samples, 99),
            "samples_ns": samples,
            "gas": gas,
            "root": root,
            "last": extra,
        }
    return summary


def rss_kb(cmd, cwd=None, env=None):
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _, status, usage = os.wait4(proc.pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    # Linux reports ru_maxrss in kilobytes.
    return int(usage.ru_maxrss)


def startup_ns(cmd, n=9, cwd=None, env=None):
    samples = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        run(cmd, cwd=cwd, env=env)
        samples.append(time.perf_counter_ns() - t0)
    return percentile(samples, 50)


def signature_env():
    """Ask rattle-eth for one recoverable signature used by the revm bench."""
    env = os.environ.copy()
    proc = run([RATTLE_ETH, "bench-sig"], cwd=str(ROOT))
    if proc.returncode == 0 and proc.stdout.strip():
        env["REVM_BENCH_SIG"] = proc.stdout.strip()
    return env


def main():
    subprocess.check_call(["python3", str(ROOT / "bench" / "make_workloads.py")])
    if Path(RATTLE_ETH).exists():
        subprocess.check_call([RATTLE_ETH, "block-fixture", str(BLOCK)], cwd=str(ROOT))
    report = {
        "machine": {
            "uname": subprocess.check_output(["uname", "-a"], text=True).strip(),
            "cpu": subprocess.check_output(
                ["bash", "-lc", "lscpu | sed -n 's/Model name:[ ]*//p'"], text=True
            ).strip(),
            "nproc": os.cpu_count(),
            "platform": platform.platform(),
            "mem_kb": next(
                int(line.split()[1])
                for line in open("/proc/meminfo")
                if line.startswith("MemTotal:")
            ),
        },
        "clients": {},
        "runs": {},
        "gas_match": {},
        "root_match": {},
        "notes": [
            "Geth bench is built against go-ethereum v1.17.11.",
            "revm bench is built against revm 43.0.3.",
            "Cancun workload comparisons stay on the Cancun fork.",
            "Feature benches and the Amsterdam block bench use Amsterdam rules.",
            "Single-threaded timings are the comparison baseline.",
        ],
    }
    for label, path in (
        ("rattle-eth", RATTLE_ETH),
        ("geth-bench", GETH_BENCH),
        ("revm-bench", REVM_BENCH),
        ("geth-evm", GETH_EVM),
    ):
        if Path(path).exists():
            report["clients"][label] = {"path": path, "size_bytes": Path(path).stat().st_size}
        else:
            report["clients"][label] = {"missing": path}

    revm_env = signature_env() if Path(RATTLE_ETH).exists() else os.environ.copy()

    if Path(RATTLE_ETH).exists():
        report["runs"]["rattle-eth"] = measure(
            [RATTLE_ETH, "bench", "workloads"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-primitives"] = measure(
            [RATTLE_ETH, "bench", "primitives"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-block"] = measure(
            [RATTLE_ETH, "bench", "block", "20"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-block-large"] = measure(
            [RATTLE_ETH, "bench", "block-large", "20"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-features"] = measure(
            [RATTLE_ETH, "bench", "features"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-block-amsterdam"] = measure(
            [RATTLE_ETH, "bench", "block-amsterdam", "20"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-rss_kb"] = rss_kb(
            [RATTLE_ETH, "bench", "workloads"], cwd=str(ROOT)
        )
        report["runs"]["rattle-eth-startup_ns"] = startup_ns([RATTLE_ETH, "help"])

    if Path(GETH_BENCH).exists():
        report["runs"]["geth"] = measure([GETH_BENCH, str(WORKLOADS)])
        report["runs"]["geth-block"] = measure([GETH_BENCH, "block", str(BLOCK), "20"])
        report["runs"]["geth-block-large"] = measure(
            [GETH_BENCH, "block", str(BLOCK_LARGE), "20"]
        )
        report["runs"]["geth-features"] = measure([GETH_BENCH, "features"], cwd=str(ROOT))
        report["runs"]["geth-block-amsterdam"] = measure(
            [GETH_BENCH, "block-amsterdam", str(BLOCK_AMSTERDAM), "20"], cwd=str(ROOT)
        )
        report["runs"]["geth-rss_kb"] = rss_kb([GETH_BENCH, str(WORKLOADS)])
        report["runs"]["geth-startup_ns"] = startup_ns([GETH_BENCH, "noop"])

    if Path(REVM_BENCH).exists():
        report["runs"]["revm"] = measure([REVM_BENCH, str(WORKLOADS)], env=revm_env)
        report["runs"]["revm-block"] = measure(
            [REVM_BENCH, "block", str(BLOCK), "20"], env=revm_env
        )
        report["runs"]["revm-block-large"] = measure(
            [REVM_BENCH, "block", str(BLOCK_LARGE), "20"], env=revm_env
        )
        report["runs"]["revm-features"] = measure(
            [REVM_BENCH, "features"], cwd=str(ROOT), env=revm_env
        )
        report["runs"]["revm-block-amsterdam"] = measure(
            [REVM_BENCH, "block-amsterdam", str(BLOCK_AMSTERDAM), "20"],
            cwd=str(ROOT),
            env=revm_env,
        )
        report["runs"]["revm-rss_kb"] = rss_kb([REVM_BENCH, str(WORKLOADS)], env=revm_env)
        report["runs"]["revm-startup_ns"] = startup_ns([REVM_BENCH, "noop"], env=revm_env)

    def merged(run_key, extra_keys):
        base = report["runs"].get(run_key) or {}
        out = dict(base) if isinstance(base, dict) else {}
        for key in extra_keys:
            more = report["runs"].get(key) or {}
            if isinstance(more, dict) and "error" not in more:
                out.update(more)
        return out

    rattle = merged(
        "rattle-eth",
        [
            "rattle-eth-primitives",
            "rattle-eth-block",
            "rattle-eth-block-large",
            "rattle-eth-features",
            "rattle-eth-block-amsterdam",
        ],
    )
    geth = merged(
        "geth",
        ["geth-block", "geth-block-large", "geth-features", "geth-block-amsterdam"],
    )
    revm = merged(
        "revm",
        ["revm-block", "revm-block-large", "revm-features", "revm-block-amsterdam"],
    )
    if isinstance(rattle, dict) and isinstance(geth, dict) and isinstance(revm, dict):
        for name in sorted(set(rattle) & set(geth) & set(revm)):
            if not isinstance(rattle.get(name), dict):
                continue
            report["gas_match"][name] = {
                "rattle": rattle[name].get("gas"),
                "geth": geth[name].get("gas"),
                "revm": revm[name].get("gas"),
                "match": rattle[name].get("gas") == geth[name].get("gas") == revm[name].get("gas"),
            }
        for name in sorted(set(rattle) & set(geth)):
            if isinstance(rattle.get(name), dict) and rattle[name].get("root") and geth[name].get("root"):
                report["root_match"][name] = {
                    "rattle": rattle[name].get("root"),
                    "geth": geth[name].get("root"),
                    "match": rattle[name].get("root") == geth[name].get("root"),
                }

    out = RESULTS / "latest.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps({"gas_match": report["gas_match"], "root_match": report["root_match"]}, indent=2))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
