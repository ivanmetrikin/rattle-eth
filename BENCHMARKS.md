# Benchmarks

Measured comparison of `rattle-eth` with Geth and revm after the Glamsterdam execution-layer upgrade. Every kept sample used the same inputs. Gas totals matched on every EVM, feature, and block workload. State roots that both rattle-eth and Geth compute matched.

## Machine

| Item | Value |
|---|---|
| CPU | Intel Xeon Processor, family 6 model 173, 4 cores / 4 threads, KVM |
| ISA | x86_64, AVX2, AVX-512, BMI2, ADX |
| OS | Linux 6.12.120+, Ubuntu guest |
| RAM | 16,387,308 kB `MemTotal` |
| Date | 2026-12-19 |

Full `lscpu` output is in `bench/results/machine.txt`. The harness ran after the correctness suite, on an otherwise idle machine.

## Pinned clients

| Client | Version | What was timed |
|---|---|---|
| rattle-eth | this repository, O3 whole-program unproved build | `build/rattle-eth`, 2,704,544 bytes, sha256 `b39c23b7cb19de97b4604c42fe3d1ffd72fbc80206ab4cd0926b4ff65075bd8c` |
| Rattle compiler | stage 5 bootstrap, sha256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` | `/opt/rattle-src/rattle/build/rattle` |
| Geth | 1.17.11-stable `8f1cb155` | official binary, plus `bench/geth-bench` against `go-ethereum` v1.17.11 |
| Reth | 2.12.1 `749867fe` | official binary, used for size only |
| revm | 43.0.3 | `bench/revm-bench` release build, k256 0.13 for `ecrecover` |
| Fixtures | `ethereum/execution-specs` release `tests@v21.0.3` | Prague, Osaka, and Amsterdam state and blockchain fixtures |

`ethereum/execution-spec-tests` is archived. The fixtures used here are the `tests@v21.0.3` release published from `ethereum/execution-specs` on 2026-11-20.

Cancun workload comparisons stay on the Cancun fork. Feature benches and the Amsterdam block bench use Amsterdam rules. revm 43.0.3 is the comparison build that supports Amsterdam. Single-threaded timings are the comparison baseline. The block path recovers senders with one Montgomery batch inversion per block and does not use extra threads.

## Methodology

1. Build `rattle-eth` with `rattle build --unproved -O3 --whole-program`. Geth is the official release binary. revm and the Geth harness are release builds.
2. Use the same bytecode, calldata, prestate, and block fixture for every client.
3. Warm up once, then take 7 timed samples of each client's own inner loop. Report the median, and the p95 and p99 of those samples. With 7 samples, both p95 and p99 are the slowest sample.
4. Time only execution. State setup stays outside the timer. The EVM gas totals exclude the 21,000 intrinsic gas. Feature benches apply the Amsterdam calldata floor.
5. Keep a sample only when gas matches. For the block fixtures and the MPT bench, also require the state root or trie root to match Geth.
6. Peak RSS is `ru_maxrss` from `wait4`. Cold startup is the median of process launches of a command that exits immediately: `rattle-eth help`, `geth-bench noop`, and `revm-bench noop`.
7. Compilation time is wall time on this machine. Rattle times rebuild the standard library from source.
8. Throughput in MB/s is the timed byte count divided by the median wall time.

Workloads:

- Keccak-256 of 20,000 copies of a 1 KiB buffer.
- RLP encode and decode, 20,000 times, of the same 107-byte list.
- 1,000 MPT inserts of 32-byte keys, then the root. The root is `4592ecc951d39fa181d64f1856551ef1b1aeec86b7f74d7aea926db88186a4ec`.
- `ecrecover`, 200 times, of one signature over `keccak256("rattle-eth-bench")`.
- EVM: ADD loop, KECCAK256 loop, Fibonacci-style ADD/SWAP, SSTORE loop, ERC-20-like SLOAD/SSTORE decrements, CREATE, and nested CALL.
- Amsterdam features: `CLZ`, `DUPN`, `P256VERIFY`, and BLS12-381 `G1ADD`.
- One Cancun block of 8 signed legacy transfers, executed 20 times, including sender recovery and, for rattle-eth and Geth, the state root.
- One Cancun block of 50 signed legacy transfers, executed 20 times, with the same root check.
- One Amsterdam block of 8 transfers, executed 20 times, with the same root check.

## Correctness gates

| Check | Result |
|---|---|
| Built-in `rattle-eth test` | passed on the O3 binary |
| `rlptest.json` / `invalidRLPTest.json` | 28 / 0 and 26 / 0 |
| `trietest.json` / `trieanyorder.json` / secure trie | 5 / 0, 7 / 0, 3 / 0 |
| Cancun GeneralStateTests | 2,642 files, 2,642 passed, 0 failed |
| Cancun roots vs Geth 1.17.11 | 37,724 compared, 0 mismatch |
| Prague state fixtures | 2,228 files, 13,919 passed; Geth roots 13,919 compared, 0 mismatch |
| Osaka state fixtures | 2,192 files, 14,664 passed; Geth roots 14,664 compared, 0 mismatch |
| Amsterdam state fixtures | 2,719 files, 16,907 passed; Geth roots 16,907 compared, 0 mismatch |
| Prague blockchain fixtures | 2,342 files, 16,540 passed; Geth passed 16,540 |
| Osaka blockchain fixtures | 2,349 files, 17,463 passed; Geth passed 17,463 |
| Amsterdam blockchain fixtures | 3,195 files, 26,417 passed; Geth passed 26,411 |
| 8-transfer block state root | `c7d05c6ae04db76bad2d211c56d5cb0be60e493fc1d0f02db35011b6e4e75136` |
| 50-transfer block state root | `93898888d1f5c3975e0c4faa43c4fa0bb04d2816f15bc885302841c542f49355` |
| Amsterdam block state root | `08901f1801bc13c41e43f29cd13010e1765b73550d5d24c329d2d15b68296909` |
| MPT root | identical on rattle-eth and Geth |

Geth 1.17.11 rejects 6 Amsterdam blockchain cases with an access-list hash mismatch against the official fixture. rattle-eth accepts those cases and matches the fixture:

- `bal_post_execution_calls_net_storage_at_last_index.json`
- `bal_withdrawals_and_dequeues_net_balance_at_last_index.json`
- `withdrawals_credited_before_request_system_call.json` for BuilderDeposit, BuilderExit, Consolidation, and Withdrawal

## Pass 1 → Pass 2 → Pass 3

Pass 1 is the first Cancun client. Pass 2 replaced the portable secp256k1 path and the Keccak permutation. Pass 3 is this Glamsterdam client, measured on the same machine with the harness above. Pass 1 and Pass 2 used revm 19.7.0. Pass 3 uses revm 43.0.3 so the Amsterdam comparisons are on the same fork.

| Measurement | Pass 1 | Pass 2 | Pass 3 |
|---|---:|---:|---:|
| `ecrecover`, ops/s | 46.21 | 17,518.59 | 34,191.52 |
| 8-transfer block, median ms | 3,463.910 | 15.209 | 6.314 |
| 50-transfer block, median ms | not recorded | 97.164 | 41.964 |
| Keccak-256, MB/s | 379.03 | 586.93 | 586.51 |
| KECCAK256 EVM loop, median ms | not recorded | 1.931 | 2.006 |
| EVM workloads led by rattle-eth vs Geth and revm | 6 / 7 | 7 / 7 vs Geth, 6 / 7 vs revm on the later revm build | 7 / 7 |

Pass 2 still trailed Geth on `ecrecover` (17,518.59 vs 33,961.15 ops/s), on the 8-transfer block (15.209 vs 7.134 ms), and on the 50-transfer block (97.164 vs 42.832 ms).

## EVM throughput

Median Mgas/s is execution gas divided by median wall time.

| Workload | Gas | rattle-eth Mgas/s | Geth Mgas/s | revm Mgas/s | rattle-eth median / p95 ms | Geth median / p95 ms | revm median / p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| ADD loop | 440,000 | 570.18 | 107.96 | 382.74 | 0.772 / 0.789 | 4.076 / 4.175 | 1.150 / 1.173 |
| KECCAK256 loop | 352,600 | 175.77 | 159.54 | 141.72 | 2.006 / 2.119 | 2.210 / 2.539 | 2.488 / 2.516 |
| Fibonacci ADD/SWAP | 117,600 | 281.59 | 35.93 | 165.49 | 0.418 / 0.435 | 3.273 / 3.549 | 0.711 / 0.733 |
| SSTORE loop | 56,665,720 | 139,435 | 16,899 | 131,464 | 0.406 / 0.434 | 3.353 / 3.583 | 0.431 / 0.438 |
| ERC-20-like storage | 467,200 | 4,022.87 | 442.05 | 2,690.56 | 0.116 / 0.123 | 1.057 / 1.236 | 0.174 / 0.179 |
| CREATE | 10,243,520 | 47,965 | 8,215 | 36,501 | 0.214 / 0.253 | 1.247 / 1.547 | 0.281 / 0.284 |
| Nested CALL | 380,480 | 892.29 | 231.46 | 820.59 | 0.426 / 0.435 | 1.644 / 1.816 | 0.464 / 0.470 |

rattle-eth leads Geth and revm on all 7 Cancun EVM workloads.

## Amsterdam features

| Workload | Gas | rattle-eth median / p95 ms | Geth median / p95 ms | revm median / p95 ms |
|---|---:|---:|---:|---:|
| CLZ | 3,400,000 | 0.418 / 0.433 | 3.040 / 3.417 | 0.700 / 0.718 |
| DUPN | 3,188,000 | 0.436 / 0.443 | 2.645 / 2.784 | 0.546 / 0.552 |
| P256VERIFY | 1,009,600 | 2.918 / 3.142 | 3.148 / 3.360 | 9.071 / 9.126 |
| BLS12-381 G1ADD | 2,510,720 | 0.373 / 0.390 | 1.270 / 1.369 | 0.741 / 0.755 |

## Block execution

The block timer includes sender recovery, transaction execution, and, for rattle-eth and Geth, the post-state root. revm's block bench checks gas and the sender nonce and does not compute an MPT state root.

### 8 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 6.314 | 6.573 | 532.16 | matches Geth |
| Geth | 7.049 | 7.437 | 476.69 | `c7d05c6a…5136` |
| revm | 23.027 | 23.143 | 145.91 | not computed |

### 50 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 41.964 | 42.073 | 500.43 | matches Geth |
| Geth | 42.654 | 43.030 | 492.33 | `93898888…9355` |
| revm | 144.120 | 155.363 | 145.71 | not computed |

Gas for the 20 executions is 21,000,000 on every client.

### Amsterdam 8 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 8.070 | 8.287 | 871.41 | matches Geth |
| Geth | 9.863 | 10.537 | 712.98 | `08901f18…6909` |
| revm | 23.075 | 23.501 | 304.75 | not computed |

Receipt gas for the 20 Amsterdam executions is 7,032,000. Header block gas is 3,672,000, the Amsterdam `max(execution, state)` accounting.

## Primitives

| Primitive | rattle-eth | Geth | revm |
|---|---:|---:|---:|
| Keccak-256, MB/s | 586.51 | 478.33 | 578.60 |
| Keccak median / p95 ms | 34.919 / 34.937 | 42.816 / 42.854 | 35.396 / 35.696 |
| RLP encode+decode, MB/s | 807.29 | 114.50 | not measured |
| RLP median / p95 ms | 2.651 / 2.713 | 18.690 / 20.550 | not measured |
| MPT 1,000 inserts + root, ms | 0.336 | 0.504 | not measured |
| MPT p95 ms | 0.346 | 0.596 | not measured |
| `ecrecover`, ops/s | 34,191.52 | 33,833.60 | 7,260.15 |
| `ecrecover` median / p95 ms | 5.849 / 5.881 | 5.911 / 5.966 | 27.548 / 33.263 |

revm has no RLP or MPT implementation in this harness. `ecrecover` leads Geth and revm on this run. The median is 34,192 ops/s, short of the 36,000 ops/s target.

## System metrics

| Metric | rattle-eth | Geth | Reth | revm bench |
|---|---:|---:|---:|---:|
| Client binary bytes | 2,704,544 | 66,710,360 | 135,808,840 | 2,610,984 bench binary |
| Peak RSS, KiB, same workload command | 13,304 | 17,920 for `geth-bench` | not remeasured | 13,304 |
| Cold startup median | 0.190 ms | 3.138 ms for `geth-bench noop` | not remeasured | 0.618 ms |
| Compile time | 0.574 s dev, 1.856 s O3 | official binary | official binary | earlier clean release 14.974 s |

`geth-bench` and `revm-bench` are harnesses, not the full clients. rattle-eth is smaller than the Geth and Reth client binaries and larger than the revm harness binary. Peak RSS of the rattle-eth workload process and the revm harness process is the same 13,304 KiB on this run. Startup is lower for rattle-eth than for both harnesses. The O3 compile is faster than the earlier revm clean release build.

`bazel build //verified` succeeded with the stage-5 compiler.

## Formal verification

| Module | Dialect | What was checked | Result |
|---|---|---|---|
| `src/*.rs` | Rattle Rust dialect | compiled with `--unproved` | no theorem; used for tests and benchmarks |
| `verified/src/lib.rt` | plain Rattle | `bazel build //verified` with the stage-5 compiler | succeeded |
| `verified/specs/Lib.antt` | AnTT | contracts of the helper crate | succeeded |

The proved helpers include the earlier stack, gas, memory, RLP, Keccak, and jumpdest bounds, plus:

- `within_cap`
- `dupn_immediate_ok` and `exchange_immediate_ok`
- `amsterdam_floor_tokens`
- `bal_item_limit`
- `amsterdam_tx_gas_ok`

The execution client itself stays in the Rust dialect. The benchmark binary is the unproved O3 build.

## Gaps

- Precompile `0x0a`, KZG point evaluation, fails the call.
- `BLOCKHASH` returns a supplied ancestor hash inside the 256-block window, and zero when no ancestor hashes are supplied. There is no chain database.
- There is no persistent database, p2p stack, or Engine API.
- JSON-RPC is a small HTTP/1.1 subset.
- secp256k1 recovery is variable-time. The repeated-signature bench is 34,192 ops/s, ahead of Geth's 33,834 ops/s and short of 36,000 ops/s.
- The EVM is an interpreter.
- The rattle-eth O3 binary is 2,704,544 bytes. The revm harness binary is 2,610,984 bytes.

Raw samples are in `bench/results/latest.json`. System measurements are in `bench/results/system.json`.
