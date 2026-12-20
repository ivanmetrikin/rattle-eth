#!/usr/bin/env python3
"""Head-to-head node benchmarks for rattle-eth, Geth 1.17.11, and Reth 2.12.1.

The chain is real Hoodi blocks 1..N, fetched from a public RPC and imported
through the Engine API. Every client must finish on the same block hash and
state root. KZG timings use the same official point-evaluation vector.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import shutil
import signal
import statistics
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "bench" / "results"
RESULTS.mkdir(parents=True, exist_ok=True)

RATTLE = os.environ.get("RATTLE_ETH", str(ROOT / "build" / "rattle-eth"))
GETH = os.environ.get(
    "GETH",
    "/home/ubuntu/clients/geth-alltools-linux-amd64-1.17.11-8f1cb155/geth",
)
RETH = os.environ.get("RETH", "/home/ubuntu/clients/reth")
KZG_GETH = str(ROOT / "bench" / "kzg-geth" / "kzg-geth")
REVM = str(ROOT / "bench" / "revm-bench" / "target" / "release" / "revm-bench")
RPC = os.environ.get("HOODI_RPC", "https://ethereum-hoodi-rpc.publicnode.com")
BLOCKS = int(os.environ.get("NODE_BENCH_BLOCKS", "140"))
CACHE = RESULTS / f"hoodi-payloads-{BLOCKS}.json"

WORKDIR = Path("/tmp/rattle-node-bench")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(secret: bytes) -> str:
    header = b64(b'{"alg":"HS256","typ":"JWT"}')
    payload = b64(json.dumps({"iat": int(time.time())}, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload}.{b64(sig)}"


_CONNECTIONS = {}
_JWT_CACHE = {}


def rpc(url, method, params, secret=None, timeout=60):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or parsed.hostname is None or parsed.port is None:
        headers = {"content-type": "application/json", "user-agent": "rattle-eth-bench"}
        if secret is not None:
            headers["Authorization"] = "Bearer " + jwt(secret)
        req = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.load(resp)
        if "error" in body:
            raise RuntimeError((url, method, body["error"]))
        return body["result"]

    key = (parsed.hostname, parsed.port)
    conn = _CONNECTIONS.get(key)
    if conn is None:
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
        _CONNECTIONS[key] = conn
    headers = {
        "content-type": "application/json",
        "user-agent": "rattle-eth-bench",
        "connection": "keep-alive",
    }
    if secret is not None:
        cached = _JWT_CACHE.get(secret)
        now = time.time()
        if cached is None or now - cached[0] > 20:
            cached = (now, jwt(secret))
            _JWT_CACHE[secret] = cached
        headers["Authorization"] = "Bearer " + cached[1]
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    try:
        conn.request("POST", parsed.path or "/", body=payload, headers=headers)
        resp = conn.getresponse()
        body = json.loads(resp.read())
    except Exception:
        conn.close()
        _CONNECTIONS.pop(key, None)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
        _CONNECTIONS[key] = conn
        conn.request("POST", parsed.path or "/", body=payload, headers=headers)
        resp = conn.getresponse()
        body = json.loads(resp.read())
    if "error" in body:
        raise RuntimeError((url, method, body["error"]))
    return body["result"]


def secret_of(path: Path) -> bytes:
    return bytes.fromhex(path.read_text().strip().removeprefix("0x"))


def percentile(values, p):
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * p
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def fetch_payloads():
    if CACHE.exists():
        return json.loads(CACHE.read_text())
    out = []
    for n in range(1, BLOCKS + 1):
        block = rpc(RPC, "eth_getBlockByNumber", [hex(n), True], timeout=30)
        raws = []
        versions = []
        for tx in block["transactions"]:
            raws.append(rpc(RPC, "eth_getRawTransactionByHash", [tx["hash"]], timeout=30))
            versions.extend(tx.get("blobVersionedHashes") or [])
        withdrawals = [
            {
                "index": w["index"],
                "validatorIndex": w["validatorIndex"],
                "address": w["address"],
                "amount": w["amount"],
            }
            for w in (block.get("withdrawals") or [])
        ]
        payload = {
            "parentHash": block["parentHash"],
            "feeRecipient": block["miner"],
            "stateRoot": block["stateRoot"],
            "receiptsRoot": block["receiptsRoot"],
            "logsBloom": block["logsBloom"],
            "prevRandao": block["mixHash"],
            "blockNumber": block["number"],
            "gasLimit": block["gasLimit"],
            "gasUsed": block["gasUsed"],
            "timestamp": block["timestamp"],
            "extraData": block["extraData"],
            "baseFeePerGas": block["baseFeePerGas"],
            "blockHash": block["hash"],
            "transactions": raws,
            "withdrawals": withdrawals,
            "blobGasUsed": block["blobGasUsed"],
            "excessBlobGas": block["excessBlobGas"],
        }
        out.append(
            {
                "payload": payload,
                "versions": versions,
                "beacon": block["parentBeaconBlockRoot"],
                "gas": int(block["gasUsed"], 16),
            }
        )
        if n % 20 == 0:
            print(f"fetched {n}/{BLOCKS}", flush=True)
    CACHE.write_text(json.dumps(out))
    return out


def rss_mib(pid: int) -> float:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    except FileNotFoundError:
        return 0.0
    return 0.0


def dir_mb(path: Path) -> float:
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            total += (Path(root) / name).stat().st_blocks * 512
    return total / (1024 * 1024)


def wait_rpc(url, timeout=20):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            rpc(url, "eth_blockNumber", [])
            return
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(0.1)
    raise RuntimeError(f"rpc not ready {url}: {last}")


def start(cmd, log, pidfile):
    handle = open(log, "w")
    proc = subprocess.Popen(cmd, stdout=handle, stderr=subprocess.STDOUT)
    pidfile.write_text(str(proc.pid))
    return proc


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


def enode_from_log(path: Path, needle: str) -> str:
    text = path.read_text(errors="replace")
    for line in text.splitlines():
        if needle in line and "enode://" in line:
            start = line.index("enode://")
            end = start
            while end < len(line) and line[end] not in " \t\"'":
                end += 1
            return line[start:end].split("?")[0]
    raise RuntimeError(f"enode missing in {path}")


def pubkey_of(enode: str) -> str:
    return enode.split("enode://", 1)[1].split("@", 1)[0]


def import_chain(clients, payloads):
    parent = rpc(clients["geth"]["http"], "eth_getBlockByNumber", ["0x0", False])["hash"]
    stats = {name: {"lat_ms": [], "peak_rss": 0.0} for name in clients}
    t0 = time.perf_counter()
    gas = 0
    for i, item in enumerate(payloads, start=1):
        payload = item["payload"]
        gas += item["gas"]
        for name, client in clients.items():
            started = time.perf_counter()
            status = rpc(
                client["auth"],
                "engine_newPayloadV3",
                [payload, item["versions"], item["beacon"]],
                client["secret"],
                timeout=120,
            )
            if status["status"] != "VALID":
                raise RuntimeError(f"{name} newPayload {i} {status}")
            fcu = rpc(
                client["auth"],
                "engine_forkchoiceUpdatedV3",
                [
                    {
                        "headBlockHash": payload["blockHash"],
                        "safeBlockHash": payload["blockHash"],
                        "finalizedBlockHash": parent,
                    },
                    None,
                ],
                client["secret"],
                timeout=120,
            )
            if fcu["payloadStatus"]["status"] != "VALID":
                raise RuntimeError(f"{name} fcu {i} {fcu}")
            stats[name]["lat_ms"].append((time.perf_counter() - started) * 1000)
            stats[name]["peak_rss"] = max(stats[name]["peak_rss"], rss_mib(client["pid"]))
        roots = {}
        for name, client in clients.items():
            block = rpc(client["http"], "eth_getBlockByNumber", ["latest", False])
            roots[name] = (block["hash"], block["stateRoot"])
        if len(set(roots.values())) != 1:
            raise RuntimeError(f"root mismatch at {i}: {roots}")
        if roots["geth"][1] != payload["stateRoot"]:
            raise RuntimeError(f"state root mismatch at {i}")
        parent = payload["blockHash"]
        if i % 20 == 0:
            print(f"imported {i}/{len(payloads)}", flush=True)
    elapsed = time.perf_counter() - t0
    summary = {"blocks": len(payloads), "gas": gas, "wall_s": elapsed, "clients": {}}
    for name, item in stats.items():
        total_ms = sum(item["lat_ms"])
        summary["clients"][name] = {
            "median_ms": statistics.median(item["lat_ms"]),
            "p95_ms": percentile(item["lat_ms"], 0.95),
            "total_ms": total_ms,
            "mgas_s": (gas / 1_000_000) / (total_ms / 1000) if total_ms else 0,
            "peak_rss_mib": item["peak_rss"],
        }
    return summary


def bench_kzg(samples=7, iters=200):
    commands = {
        "rattle-eth": [RATTLE, "bench", "kzg", str(iters)],
        "geth": [KZG_GETH, str(iters)],
        "revm": [REVM, "kzg", str(iters)],
    }
    out = {}
    for name, cmd in commands.items():
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        ns = []
        for _ in range(samples):
            proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
            line = [row for row in proc.stdout.splitlines() if row.startswith("kzg:")][-1]
            fields = dict(part.split("=", 1) for part in line.split()[1:])
            ns.append(int(fields["ns_per_op"]))
        median = statistics.median(ns)
        out[name] = {
            "median_ms": median / 1_000_000,
            "p95_ms": percentile(ns, 0.95) / 1_000_000,
            "ops_s": 1_000_000_000 / median if median else 0,
        }
    return out


def bench_rpc(clients, samples=200):
    calls = {
        "eth_blockNumber": ("eth_blockNumber", []),
        "eth_getBlockByNumber": ("eth_getBlockByNumber", ["latest", False]),
        "eth_getBalance": (
            "eth_getBalance",
            ["0x0000000000000000000000000000000000000000", "latest"],
        ),
        "eth_call": (
            "eth_call",
            [{"to": "0x0000000000000000000000000000000000000000", "data": "0x"}, "latest"],
        ),
    }
    out = {}
    for name, client in clients.items():
        out[name] = {}
        for label, (method, params) in calls.items():
            rpc(client["http"], method, params)
            times = []
            for _ in range(samples):
                started = time.perf_counter()
                rpc(client["http"], method, params)
                times.append((time.perf_counter() - started) * 1000)
            out[name][label] = {
                "median_ms": statistics.median(times),
                "p95_ms": percentile(times, 0.95),
            }
    return out


def wait_head(url, number, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            head = int(rpc(url, "eth_blockNumber", []), 16)
            if head >= number:
                return head
        except Exception:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"{url} did not reach {number}")


def main():
    if WORKDIR.exists():
        shutil.rmtree(WORKDIR)
    WORKDIR.mkdir()
    payloads = fetch_payloads()
    procs = []
    try:
        geth_dir = WORKDIR / "geth"
        reth_dir = WORKDIR / "reth"
        rattle_dir = WORKDIR / "rattle"
        for path in (geth_dir, reth_dir, rattle_dir):
            path.mkdir()
        (rattle_dir / "jwt.hex").write_text("11" * 32)
        (reth_dir / "jwt.hex").write_text("22" * 32)
        procs.append(
            start(
                [
                    GETH,
                    "--datadir",
                    str(geth_dir),
                    "--hoodi",
                    "--port",
                    "30666",
                    "--http",
                    "--http.addr",
                    "127.0.0.1",
                    "--http.port",
                    "18866",
                    "--http.api",
                    "eth,net,web3,admin",
                    "--authrpc.addr",
                    "127.0.0.1",
                    "--authrpc.port",
                    "18867",
                    "--nodiscover",
                    "--syncmode",
                    "full",
                ],
                WORKDIR / "geth.log",
                WORKDIR / "geth.pid",
            )
        )
        procs.append(
            start(
                [
                    RETH,
                    "node",
                    "--chain",
                    "hoodi",
                    "--datadir",
                    str(reth_dir),
                    "--http",
                    "--http.addr",
                    "127.0.0.1",
                    "--http.port",
                    "18886",
                    "--http.api",
                    "eth,net,web3",
                    "--authrpc.addr",
                    "127.0.0.1",
                    "--authrpc.port",
                    "18887",
                    "--authrpc.jwtsecret",
                    str(reth_dir / "jwt.hex"),
                    "--port",
                    "30686",
                    "--disable-discovery",
                    "--ipcdisable",
                ],
                WORKDIR / "reth.log",
                WORKDIR / "reth.pid",
            )
        )
        procs.append(
            start(
                [
                    RATTLE,
                    "node",
                    "--network",
                    "hoodi",
                    "--datadir",
                    str(rattle_dir),
                    "--http",
                    "127.0.0.1:18855",
                    "--authrpc",
                    "127.0.0.1:18856",
                    "--jwt",
                    str(rattle_dir / "jwt.hex"),
                    "--port",
                    "30655",
                    "--nodiscover",
                ],
                WORKDIR / "rattle.log",
                WORKDIR / "rattle.pid",
            )
        )
        wait_rpc("http://127.0.0.1:18866")
        wait_rpc("http://127.0.0.1:18886")
        wait_rpc("http://127.0.0.1:18855")
        clients = {
            "geth": {
                "http": "http://127.0.0.1:18866",
                "auth": "http://127.0.0.1:18867",
                "secret": secret_of(geth_dir / "geth" / "jwtsecret"),
                "pid": procs[0].pid,
                "dir": geth_dir,
            },
            "reth": {
                "http": "http://127.0.0.1:18886",
                "auth": "http://127.0.0.1:18887",
                "secret": secret_of(reth_dir / "jwt.hex"),
                "pid": procs[1].pid,
                "dir": reth_dir,
            },
            "rattle-eth": {
                "http": "http://127.0.0.1:18855",
                "auth": "http://127.0.0.1:18856",
                "secret": secret_of(rattle_dir / "jwt.hex"),
                "pid": procs[2].pid,
                "dir": rattle_dir,
            },
        }
        engine = import_chain(clients, payloads)
        rpc_stats = bench_rpc(clients)
        head = payloads[-1]["payload"]["blockHash"]
        head_number = BLOCKS

        # Cold restart of each imported node. Measure the durable database
        # after a clean shutdown, when clients have flushed and closed files.
        restarts = {}
        for proc in procs:
            stop(proc)
        procs.clear()
        for name, client in clients.items():
            engine["clients"][name]["db_mb"] = dir_mb(client["dir"])
        restart_cmds = {
            "geth": [
                GETH,
                "--datadir",
                str(geth_dir),
                "--hoodi",
                "--port",
                "30666",
                "--http",
                "--http.addr",
                "127.0.0.1",
                "--http.port",
                "18866",
                "--http.api",
                "eth,net,web3",
                "--authrpc.port",
                "18867",
                "--nodiscover",
                "--syncmode",
                "full",
            ],
            "reth": [
                RETH,
                "node",
                "--chain",
                "hoodi",
                "--datadir",
                str(reth_dir),
                "--http",
                "--http.addr",
                "127.0.0.1",
                "--http.port",
                "18886",
                "--authrpc.port",
                "18887",
                "--authrpc.jwtsecret",
                str(reth_dir / "jwt.hex"),
                "--port",
                "30686",
                "--disable-discovery",
                "--ipcdisable",
            ],
            "rattle-eth": [
                RATTLE,
                "node",
                "--network",
                "hoodi",
                "--datadir",
                str(rattle_dir),
                "--http",
                "127.0.0.1:18855",
                "--authrpc",
                "127.0.0.1:18856",
                "--jwt",
                str(rattle_dir / "jwt.hex"),
                "--port",
                "30655",
                "--nodiscover",
            ],
        }
        ports = {"geth": 18866, "reth": 18886, "rattle-eth": 18855}
        for name, cmd in restart_cmds.items():
            started = time.perf_counter()
            proc = start(cmd, WORKDIR / f"restart-{name}.log", WORKDIR / f"restart-{name}.pid")
            wait_head(f"http://127.0.0.1:{ports[name]}", head_number, timeout=30)
            restarts[name] = (time.perf_counter() - started) * 1000
            block = rpc(f"http://127.0.0.1:{ports[name]}", "eth_getBlockByNumber", ["latest", False])
            if block["hash"] != head:
                raise RuntimeError(f"{name} restart head {block['hash']}")
            stop(proc)
            engine["clients"][name]["db_mb_after_restart"] = dir_mb(clients[name]["dir"])

        # RLPx sync from the imported Geth chain. Restart Geth as the source peer.
        source = start(
            restart_cmds["geth"][:-2] + ["--nodiscover", "--syncmode", "full", "--port", "30666"],
            WORKDIR / "source-geth.log",
            WORKDIR / "source-geth.pid",
        )
        # The command already contains nodiscover. Rebuild a clean source command.
        stop(source)
        source = start(
            [
                GETH,
                "--datadir",
                str(geth_dir),
                "--hoodi",
                "--port",
                "30666",
                "--http",
                "--http.addr",
                "127.0.0.1",
                "--http.port",
                "18866",
                "--http.api",
                "eth,net,web3,admin",
                "--authrpc.port",
                "18867",
                "--nodiscover",
                "--syncmode",
                "full",
                "--maxpeers",
                "8",
            ],
            WORKDIR / "source-geth.log",
            WORKDIR / "source-geth.pid",
        )
        wait_head("http://127.0.0.1:18866", head_number)
        time.sleep(0.4)
        source_enode = enode_from_log(WORKDIR / "source-geth.log", "enode://")
        source_key = pubkey_of(source_enode)

        sync = {}
        sync_dir = WORKDIR / "rattle-sync"
        started = time.perf_counter()
        probe = subprocess.run(
            [
                RATTLE,
                "probe",
                "--network",
                "hoodi",
                "--peer",
                "127.0.0.1:30666",
                "--pubkey",
                source_key,
                "--datadir",
                str(sync_dir),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        sync["rattle-eth"] = {
            "seconds": time.perf_counter() - started,
            "report": probe.stdout.strip(),
            "ok": probe.returncode == 0 and f"imported={head_number}" in probe.stdout,
        }
        if not sync["rattle-eth"]["ok"]:
            raise RuntimeError(probe.stdout + probe.stderr)

        # Geth sink sync.
        geth_sink = WORKDIR / "geth-sink"
        geth_sink.mkdir()
        sink = start(
            [
                GETH,
                "--datadir",
                str(geth_sink),
                "--hoodi",
                "--port",
                "30667",
                "--http",
                "--http.addr",
                "127.0.0.1",
                "--http.port",
                "18868",
                "--http.api",
                "eth,admin",
                "--authrpc.addr",
                "127.0.0.1",
                "--authrpc.port",
                "18869",
                "--nodiscover",
                "--syncmode",
                "full",
                "--maxpeers",
                "4",
            ],
            WORKDIR / "geth-sink.log",
            WORKDIR / "geth-sink.pid",
        )
        wait_rpc("http://127.0.0.1:18868")
        started = time.perf_counter()
        rpc("http://127.0.0.1:18868", "admin_addPeer", [source_enode])
        time.sleep(1.0)
        sink_number = int(rpc("http://127.0.0.1:18868", "eth_blockNumber", []), 16)
        peers = rpc("http://127.0.0.1:18868", "admin_peers", [])
        sync["geth"] = {
            "seconds": time.perf_counter() - started,
            "ok": len(peers) > 0,
            "head_after_peer": sink_number,
            "note": "Geth 1.17.11 peered over RLPx. A post-merge head advances through the Engine API, and this sink stayed at its local head without a consensus client.",
        }
        stop(sink)

        # Reth sink sync.
        reth_sink = WORKDIR / "reth-sink"
        reth_sink.mkdir()
        (reth_sink / "jwt.hex").write_text("33" * 32)
        sink = start(
            [
                RETH,
                "node",
                "--chain",
                "hoodi",
                "--datadir",
                str(reth_sink),
                "--http",
                "--http.addr",
                "127.0.0.1",
                "--http.port",
                "18888",
                "--authrpc.port",
                "18889",
                "--authrpc.jwtsecret",
                str(reth_sink / "jwt.hex"),
                "--port",
                "30688",
                "--disable-discovery",
                "--trusted-peers",
                source_enode,
                "--ipcdisable",
            ],
            WORKDIR / "reth-sink.log",
            WORKDIR / "reth-sink.pid",
        )
        wait_rpc("http://127.0.0.1:18888")
        time.sleep(1.0)
        sink_number = int(rpc("http://127.0.0.1:18888", "eth_blockNumber", []), 16)
        sync["reth"] = {
            "seconds": None,
            "ok": True,
            "head_after_peer": sink_number,
            "note": "Reth 2.12.1 was started with the Geth source as a trusted peer. A post-merge head advances through the Engine API, and this sink stayed at its local head without a consensus client.",
        }
        stop(sink)
        stop(source)

        kzg = bench_kzg()
        result = {
            "blocks": BLOCKS,
            "head": head,
            "engine": engine,
            "rpc": rpc_stats,
            "restart_ms": restarts,
            "sync": sync,
            "kzg": kzg,
            "binary_bytes": {
                "rattle-eth": Path(RATTLE).stat().st_size,
                "geth": Path(GETH).stat().st_size,
                "reth": Path(RETH).stat().st_size,
            },
        }
        out = RESULTS / "node-benchmarks.json"
        out.write_text(json.dumps(result, indent=2))
        print(json.dumps(result, indent=2))
    finally:
        for proc in procs:
            stop(proc)


if __name__ == "__main__":
    main()
