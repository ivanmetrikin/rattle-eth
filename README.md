# rattle-eth

An Ethereum execution client for the Amsterdam (Glamsterdam) fork, written in Anthropic's [Rattle](https://github.com/anthropics/rattle) language, with a formally verified core layer in AnTT, Rattle's specification language.

`rattle-eth` executes blocks from Cancun through Amsterdam, serves the Engine API and the core `eth_*` JSON-RPC methods, persists the chain to disk, and peers on Hoodi and Sepolia over discv4 and RLPx `eth/69`.

The benchmarks below were measured on one 4-core Intel Xeon VM against Geth 1.17.11 and Reth 2.12.1 (node benchmarks) and against Geth 1.17.11 and revm 43.0.3 (execution microbenchmarks). Methodology and raw samples are in [BENCHMARKS.md](BENCHMARKS.md).

## Benchmarks

### Hoodi block import over the Engine API

Real Hoodi blocks 1 to 140 (354 transactions, 611,447,841 gas), imported with `engine_newPayloadV3` and `engine_forkchoiceUpdatedV3`. Each timing covers execution, state-root verification, and the persistent commit, over HTTP/1.1 keep-alive. After every block all three clients agreed on the block hash and state root, and the state root matched the public Hoodi block. Head hash: `0x79b74e2e840791808475f4628c6e138b17f948a77b63d96998f26c9ebca530e2`.

| Client | Median ms/block | p95 ms/block | Total ms | Mgas/s | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|
| **rattle-eth** | **0.977** | **9.813** | **331.462** | **1,844.70** | **41.8** |
| Geth 1.17.11 | 1.599 | 17.613 | 550.089 | 1,111.54 | 153.8 |
| Reth 2.12.1 | 2.817 | 17.756 | 684.935 | 892.71 | 295.4 |

### KZG point evaluation (`0x0a`)

One official valid vector, 200 calls per sample, median of 7 samples.

| Implementation | Median ms | ops/s |
|---|---:|---:|
| **rattle-eth** | **0.212** | **4,712.8** |
| Geth `crypto/kzg4844` 1.17.11 | 0.364 | 2,743.9 |
| revm 43.0.3 | 1.063 | 941.1 |

### JSON-RPC latency

Median milliseconds over HTTP/1.1 keep-alive, 200 calls per method, after importing the 140 Hoodi blocks.

| Method | rattle-eth | Geth 1.17.11 | Reth 2.12.1 |
|---|---:|---:|---:|
| `eth_blockNumber` | **0.085** | 0.164 | 0.092 |
| `eth_getBlockByNumber` | **0.093** | 0.321 | 0.118 |
| `eth_getBalance` | **0.085** | 0.163 | 0.122 |
| `eth_call` | **0.088** | 0.171 | 0.132 |

rattle-eth had the lowest median on all four methods.

### Sync, restart, and footprint

| Metric | rattle-eth | Geth 1.17.11 | Reth 2.12.1 |
|---|---:|---:|---:|
| RLPx `eth/69` sync of the 140-block chain from local Geth | **0.245 s** | stayed at genesis | stayed at genesis |
| Cold restart to head | **51.8 ms** | 204.3 ms | 101.5 ms |
| Datadir after restart | **3.145 MB** | 9.309 MB | 4.398 MB |
| Binary size | **3,387,920 B** | 66,710,360 B | 135,808,840 B |
| Compile time | **2.809 s** (O3) | official binary | official binary |

rattle-eth downloaded headers and bodies from the local Geth node, executed every block, checked the state root, and committed to disk. Geth and Reth accepted the RLPx peer but stayed at genesis, because on a post-merge chain they advance the head through the Engine API and the harness did not run a consensus client for them. Their execution speed is therefore the Engine API import above.

### Single-threaded EVM and crypto

On the same machine, single-threaded rattle-eth was faster than both Geth 1.17.11 and revm 43.0.3 on all 18 recorded workloads: Keccak-256, RLP, MPT, `ecrecover`, seven Cancun EVM loops, four Amsterdam feature benches, and the 8-transfer, 50-transfer, and Amsterdam blocks. Gas totals matched, and state roots matched Geth.

| Workload | rattle-eth | Geth 1.17.11 | revm 43.0.3 |
|---|---:|---:|---:|
| `ecrecover`, ops/s | **34,262.66** | 33,853.52 | 7,269.53 |
| Keccak-256, MB/s | **587.49** | 477.88 | 566.98 |
| RLP encode + decode, MB/s | **769.21** | 113.08 | n/a |
| MPT 1,000 inserts + root, ms | **0.355** | 0.520 | n/a |
| SSTORE loop, ms | **0.418** | 3.314 | 0.431 |
| ERC-20-like storage, ms | **0.115** | 1.033 | 0.171 |
| 8-transfer block, ms | **6.383** | 7.005 | 23.057 |
| 50-transfer block, ms | **41.939** | 42.564 | 144.037 |
| Amsterdam 8-transfer block, ms | **7.956** | 10.130 | 23.036 |

Full tables for all workloads are in [BENCHMARKS.md](BENCHMARKS.md).

## Correctness

The O3 binary passed the checks below. Spec fixtures are from the `ethereum/execution-specs` release `tests@v21.0.3`.

| Check | Result |
|---|---|
| Built-in `rattle-eth test` | passed |
| Cancun GeneralStateTests | 2,642 passed |
| Prague, Osaka, Amsterdam state fixtures | 13,919 + 14,664 + 16,907 passed |
| Prague, Osaka, Amsterdam blockchain fixtures | 16,540 + 17,463 + 26,417 passed |
| Spec fixture total | **108,552 passed, 0 failed** |
| Official KZG point-evaluation vectors | **122 / 122** |
| Cancun KZG spec fixtures | **2,969 passed** |
| Official RLP tests (`rlptest`, `invalidRLPTest`) | 28 and 26 passed |
| Official trie tests (`trietest`, `trieanyorder`, secure trie) | 5, 7, and 3 passed |
| `bazel build //verified` | succeeded |

State roots for the Prague, Osaka, and Amsterdam state fixtures match Geth 1.17.11. Geth 1.17.11 rejects 6 Amsterdam blockchain cases with an access-list hash mismatch that rattle-eth accepts and matches to the official fixture. Those cases are listed in [BENCHMARKS.md](BENCHMARKS.md).

### Live testnets

- **Hoodi.** 3 of 3 bootnodes answered discv4 pings. Bootnode `134.209.138.84:30303` completed the RLPx handshake and `eth/69` status exchange, and its head matched the public Hoodi RPC. rattle-eth then imported blocks 1 to 315 from genesis; the block 315 hash `0x55e8649f6f89cf7e101aa6bca1290fa9d9aef479b9d2311aa5a593ba269e09b8` matched the public RPC.
- **Sepolia.** 5 of 7 bootnodes answered discv4 pings. Bootnode `138.197.51.181:30303` completed RLPx and status, and its head matched the public Sepolia RPC. Tip headers and bodies downloaded and the parent chain checked.
- **Local peering.** Geth 1.17.11 connected to a listening rattle-eth node and reported client `rattle-eth/0.2.0` with capability `eth/69`. A second rattle-eth node synced 8 Hoodi blocks from that listener.

## Architecture

The client lives in `src/` as Rattle Rust-dialect sources. The timed binary is a whole-program `-O3` build of these sources.

- **Incremental state root.** The account trie stays in memory between blocks. Committing a block rehashes only the accounts touched since the previous root, and storage roots are rebuilt only for those accounts.
- **Append-only commit log.** Each imported block appends one fsynced record to `chain.wal` containing the header, body, receipts, and state delta. A cold restart replays the log and recovers the same head and state root.
- **Zero-clone `eth_call`.** A call runs on the committed state through the EVM undo journal instead of copying the world state. The latest block JSON is served from memory. RPC and Engine API connections use HTTP/1.1 keep-alive with `TCP_NODELAY`.
- **KZG `0x0a`.** Verification uses a shared Miller loop, precomputed line evaluations for the fixed `-G2`, and 8-bit comb tables for generator multiples. G1 subgroup checks use the BLS endomorphism. The `-O3` build emits `mulx` for Montgomery multiplication.
- **`ecrecover`.** secp256k1 uses 4x64-bit limbs with Solinas reduction, Bernstein-Yang safegcd inversion, GLV decomposition, width-5 wNAF, a precomputed generator table, and Shamir's trick. Block execution recovers all senders with one Montgomery batch inversion.
- **Keccak-256.** The permutation is unrolled, with short paths for the common 32-byte, 64-byte, and 136-byte inputs.
- **Networking.** discv4 peer discovery and an RLPx listener with `eth/69`, Snappy-compressed frames, and header and body download for sync.

Also implemented: RLP, the modified Merkle Patricia trie, legacy through EIP-7702 transactions, Cancun through Amsterdam execution rules including block access lists, precompiles `0x01` to `0x11` and `0x100`, the EIP-4788 and EIP-2935 system calls, and a JWT-authenticated Engine API.

## Formal verification

AnTT is Rattle's specification language. `bazel build //verified` checks the plain-Rattle helper crate `verified/src/lib.rt` against the contracts in `verified/specs/Lib.antt`. The contracts cover:

- EVM stack push and pop bounds
- checked gas charging and the 63/64 call-gas rule
- memory-word rounding
- `u64` addition, subtraction, and carry bounds
- RLP short-string header bounds
- Keccak absorb and padding index bounds
- jump destination checks
- Amsterdam bounds: `DUPN` and `EXCHANGE` immediates, calldata floor tokens, block access list item limits, and transaction gas limits

The execution client in `src/*.rs` is compiled with `--unproved`. Integer overflow and bounds checks still panic at runtime, but Rattle makes no semantic guarantee for that build. The benchmarked binary is this unproved `-O3` build; the proved helpers are verified separately and are not linked into the timed client.

## Build and run

Requirements: x86-64 Linux with AVX2, a bootstrapped Rattle compiler, and Bazelisk installed as `bazel`. Rattle targets x86-64 Linux and links musl.

Build the compiler once:

```sh
git clone https://github.com/anthropics/rattle.git
cd rattle/antt && rustup target add x86_64-unknown-linux-musl
cd ../rattle && ./bootstrap.sh
```

The first bootstrap takes hours. Point `RATTLE` and `RATTLE_LIBRARY` at that tree, or install it at `/opt/rattle-src/rattle`, which is the path `MODULE.bazel` expects.

### Build

```sh
# Development build
scripts/build-rattle-eth.sh dev build/rattle-eth-dev

# O3 whole-program build used for the recorded measurements
scripts/build-rattle-eth.sh o3 build/rattle-eth
```

The script passes `--unproved` and compiles `src/main.rs` together with the Rattle standard library.

### Test

```sh
# Built-in unit checks
build/rattle-eth test

# Official fixtures
build/rattle-eth statetest <file.json>
build/rattle-eth blocktest <file.json>
build/rattle-eth kzg <vectors.json>
build/rattle-eth rlptest <file.json>
build/rattle-eth trietest <file.json> [--secure]
```

### Formal verification

```sh
bazel build //verified
```

### Run a node

```sh
build/rattle-eth genesis-check hoodi
build/rattle-eth node --network hoodi --datadir /tmp/rattle-hoodi \
  --http 127.0.0.1:8545 --authrpc 127.0.0.1:8551 --port 30303

# Discover Hoodi peers, or sync from one peer
build/rattle-eth probe --network hoodi
build/rattle-eth probe --network hoodi --peer HOST:30303 --pubkey HEX --datadir /tmp/rattle-probe
```

`--network sepolia` loads `chains/sepolia.json`. `--nodiscover` keeps the RLPx listener running and turns off discv4. If `--jwt PATH` is not given, the node creates `DATADIR/jwt.hex` when it is missing. The Engine API requires a JWT HS256 bearer token.

### Reproduce the benchmarks

The comparison harnesses expect Geth 1.17.11, Reth 2.12.1, and the local revm harness in `bench/revm-bench`:

```sh
python3 bench/run_benchmarks.py
python3 bench/run_node_benchmarks.py
```

## Current limitations

rattle-eth is a research client for correctness checks and apples-to-apples measurement. It is not ready for production use.

- The timed binary is the `--unproved -O3` whole-program build. Core bounds and primitives are proved separately in the AnTT layer, not in the client itself.
- Chain reorgs are not supported. The node rejects a reorg and only extends the current head.
- `engine_getBlobsV1` and `engine_getBlobsV2` return null. Blob transactions still execute when the payload carries the blob data.
- The EVM is an interpreter.
- secp256k1 recovery is variable-time.
- Performance was measured on Hoodi blocks 1 to 140, not on a multi-terabyte mainnet state.
- The live Hoodi import covered blocks 1 to 315 from genesis, plus a separate tip check. It does not catch up to a head millions of blocks ahead.
- Sepolia peering and tip download work, but execution from Sepolia genesis stops at pre-merge block 1, where difficulty and nonce are still set.

## License

Apache-2.0
