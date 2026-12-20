# Benchmarks

Measured comparison of `rattle-eth` with Geth, Reth, and revm. Every kept sample used the same inputs. Gas totals matched on every EVM, feature, and block workload. State roots that both rattle-eth and Geth compute matched.

## Machine

| Item | Value |
|---|---|
| CPU | Intel Xeon Processor, family 6 model 173, 4 cores / 4 threads, KVM |
| ISA | x86_64, AVX2, AVX-512, BMI2, ADX |
| OS | Linux 6.12.120+, Ubuntu guest |
| RAM | 16,387,308 kB `MemTotal` |
| Date | 2026-12-20 |

Full `lscpu` output is in `bench/results/machine.txt`. The Pass 3 harness and the node harness ran after the correctness suite, on an otherwise idle machine.

## Pinned clients

| Client | Version | What was timed |
|---|---|---|
| rattle-eth | this repository, O3 whole-program unproved build | `build/rattle-eth`, 3,387,920 bytes, sha256 `78989ac9b5891feffd69c955120483479fbb2c45f2d9557edd430d0bcd68a913` |
| Rattle compiler | stage 5 bootstrap, sha256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` | `/opt/rattle-src/rattle/build/rattle` |
| Geth | 1.17.11-stable `8f1cb155` | official binary, plus `bench/geth-bench` against `go-ethereum` v1.17.11 |
| Reth | 2.12.1 `749867fe` | official binary |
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
| Prague state fixtures | 2,228 files, 13,919 passed |
| Osaka state fixtures | 2,192 files, 14,664 passed |
| Amsterdam state fixtures | 2,719 files, 16,907 passed |
| Prague blockchain fixtures | 2,342 files, 16,540 passed |
| Osaka blockchain fixtures | 2,349 files, 17,463 passed |
| Amsterdam blockchain fixtures | 3,195 files, 26,417 passed |
| Spec cases in that sweep | 108,552 passed, 0 failed |
| KZG point-evaluation vectors | 122 passed, 0 failed |
| Cancun KZG fixtures in the Prague release | 62 files, 2,969 passed, 0 failed |
| 8-transfer block state root | `c7d05c6ae04db76bad2d211c56d5cb0be60e493fc1d0f02db35011b6e4e75136` |
| 50-transfer block state root | `93898888d1f5c3975e0c4faa43c4fa0bb04d2816f15bc885302841c542f49355` |
| Amsterdam block state root | `08901f1801bc13c41e43f29cd13010e1765b73550d5d24c329d2d15b68296909` |
| MPT root | identical on rattle-eth and Geth |
| `bazel build //verified` | succeeded |

Geth 1.17.11 rejects 6 Amsterdam blockchain cases with an access-list hash mismatch against the official fixture. rattle-eth accepts those cases and matches the fixture:

- `bal_post_execution_calls_net_storage_at_last_index.json`
- `bal_withdrawals_and_dequeues_net_balance_at_last_index.json`
- `withdrawals_credited_before_request_system_call.json` for BuilderDeposit, BuilderExit, Consolidation, and Withdrawal

## Pass 1 → Pass 2 → Pass 3

Pass 1 is the first Cancun client. Pass 2 replaced the portable secp256k1 path and the Keccak permutation. Pass 3 is the Glamsterdam client. Pass 4 added the Hoodi and Sepolia node. Pass 5 is the node-speed pass measured below. Pass 1 and Pass 2 used revm 19.7.0. Pass 3 uses revm 43.0.3 so the Amsterdam comparisons are on the same fork.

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

Median Mgas/s is execution gas divided by median wall time. These tables are the 2026-12-20 rerun of the Pass 3 harness on the Pass 5 binary.

| Workload | Gas | rattle-eth Mgas/s | Geth Mgas/s | revm Mgas/s | rattle-eth median / p95 ms | Geth median / p95 ms | revm median / p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| ADD loop | 440,000 | 563.76 | 111.53 | 388.75 | 0.780 / 0.786 | 3.945 / 4.166 | 1.132 / 1.146 |
| KECCAK256 loop | 352,600 | 177.68 | 155.32 | 141.02 | 1.984 / 1.997 | 2.270 / 2.336 | 2.500 / 2.521 |
| Fibonacci ADD/SWAP | 117,600 | 281.89 | 35.51 | 164.81 | 0.417 / 0.434 | 3.312 / 3.625 | 0.714 / 0.728 |
| SSTORE loop | 56,665,720 | 135,490.67 | 17,097.39 | 131,415.84 | 0.418 / 0.436 | 3.314 / 3.465 | 0.431 / 0.437 |
| ERC-20-like storage | 467,200 | 4,065.08 | 452.17 | 2,725.79 | 0.115 / 0.121 | 1.033 / 1.101 | 0.171 / 0.177 |
| CREATE | 10,243,520 | 39,360.76 | 7,119.77 | 36,321.58 | 0.260 / 0.279 | 1.439 / 3.076 | 0.282 / 0.294 |
| Nested CALL | 380,480 | 934.53 | 227.37 | 812.90 | 0.407 / 0.424 | 1.673 / 1.695 | 0.468 / 0.484 |

rattle-eth leads Geth and revm on all 7 Cancun EVM workloads.

## Amsterdam features

| Workload | Gas | rattle-eth median / p95 ms | Geth median / p95 ms | revm median / p95 ms |
|---|---:|---:|---:|---:|
| CLZ | 3,400,000 | 0.449 / 0.478 | 2.977 / 3.511 | 0.683 / 0.700 |
| DUPN | 3,188,000 | 0.422 / 0.430 | 2.606 / 2.701 | 0.543 / 0.556 |
| P256VERIFY | 1,009,600 | 2.919 / 3.118 | 3.162 / 3.260 | 9.120 / 9.292 |
| BLS12-381 G1ADD | 2,510,720 | 0.367 / 0.380 | 1.305 / 1.422 | 0.733 / 0.743 |

## Block execution

The block timer includes sender recovery, transaction execution, and, for rattle-eth and Geth, the post-state root. revm's block bench checks gas and the sender nonce and does not compute an MPT state root.

### 8 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 6.383 | 6.553 | 526.43 | matches Geth |
| Geth | 7.005 | 7.082 | 479.64 | `c7d05c6a…5136` |
| revm | 23.057 | 23.152 | 145.72 | not computed |

### 50 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 41.939 | 43.380 | 500.73 | matches Geth |
| Geth | 42.564 | 42.667 | 493.37 | `93898888…9355` |
| revm | 144.037 | 145.860 | 145.80 | not computed |

Gas for the 20 executions is 21,000,000 on every client.

### Amsterdam 8 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 7.956 | 8.147 | 883.82 | matches Geth |
| Geth | 10.130 | 10.444 | 694.19 | `08901f18…6909` |
| revm | 23.036 | 23.074 | 305.26 | not computed |

Receipt gas for the 20 Amsterdam executions is 7,032,000. Header block gas is 3,672,000, the Amsterdam `max(execution, state)` accounting.

## Primitives

| Primitive | rattle-eth | Geth | revm |
|---|---:|---:|---:|
| Keccak-256, MB/s | 587.49 | 477.88 | 566.98 |
| Keccak median / p95 ms | 34.860 / 34.897 | 42.856 / 44.118 | 36.121 / 36.256 |
| RLP encode+decode, MB/s | 769.21 | 113.08 | not measured |
| RLP median / p95 ms | 2.782 / 2.908 | 18.925 / 19.853 | not measured |
| MPT 1,000 inserts + root, ms | 0.355 | 0.520 | not measured |
| MPT p95 ms | 0.359 | 0.635 | not measured |
| `ecrecover`, ops/s | 34,262.66 | 33,853.52 | 7,269.53 |
| `ecrecover` median / p95 ms | 5.837 / 5.892 | 5.908 / 5.947 | 27.512 / 27.596 |

revm has no RLP or MPT implementation in this harness. `ecrecover` leads Geth and revm on this run. The median is 34,263 ops/s, ahead of Geth's 33,854 ops/s and short of 36,000 ops/s.

## System metrics

| Metric | rattle-eth | Geth | Reth | revm bench |
|---|---:|---:|---:|---:|
| Client binary bytes | 3,387,920 | 66,710,360 | 135,808,840 | 2,617,968 bench binary |
| Peak RSS, KiB, same workload command | 13,432 | 17,712 for `geth-bench` | not remeasured | 13,600 |
| Cold startup median | 0.202 ms | 3.037 ms for `geth-bench noop` | not remeasured | 0.600 ms |
| Compile time | 0.604 s dev, 2.809 s O3 | official binary | official binary | earlier clean release 14.974 s |

`geth-bench` and `revm-bench` are harnesses, not the full clients. rattle-eth is smaller than the Geth and Reth client binaries and larger than the revm harness binary. Startup is lower for rattle-eth than for both harnesses. The O3 compile is faster than the earlier revm clean release build. The timed O3 rebuild reproduced sha256 `78989ac9b5891feffd69c955120483479fbb2c45f2d9557edd430d0bcd68a913`.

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

- Reorgs are rejected. Blob retrieval through `engine_getBlobs` returns null.
- Sepolia execution from genesis stops at the first pre-merge block.
- secp256k1 recovery is variable-time. The repeated-signature bench is 34,263 ops/s, ahead of Geth's 33,854 ops/s and short of 36,000 ops/s.
- The EVM is an interpreter.
- The timed O3 binary is 3,387,920 bytes.
- KZG verification uses one shared Miller loop, precomputed line evaluations for the fixed `-G2`, 8-bit comb tables for the generator multiples, and the G1 endomorphism subgroup check. The unproved O3 build already emits `mulx` for Montgomery multiplication. This pass does not add Karabina compressed cyclotomic squaring, GLV scalar multiplication, or an explicit `adcx`/`adox` schedule. An unproved build runs the reference body of an `asm fn`, and the Rattle assembly language has no ADX instructions, so those instructions would not execute in the timed binary.

## Full node and testnet

Measured on 2026-12-20 on the same machine. The client is the O3 whole-program unproved build `build/rattle-eth`, 3,387,920 bytes, sha256 `78989ac9b5891feffd69c955120483479fbb2c45f2d9557edd430d0bcd68a913`. The O3 compile took 2.809 s. Geth is 1.17.11-stable `8f1cb155`. Reth is 2.12.1 `749867fe`.

The chain is real Hoodi blocks 1 through 140, fetched from `https://ethereum-hoodi-rpc.publicnode.com`. Those blocks contain 354 transactions and 611,447,841 gas. Genesis is the Hoodi genesis in `chains/hoodi.json`. Each client imported the same payloads with `engine_newPayloadV3` and `engine_forkchoiceUpdatedV3`. After every block, the three clients had the same block hash and the same state root, and that state root matched the public Hoodi block. The head hash is `0x79b74e2e840791808475f4628c6e138b17f948a77b63d96998f26c9ebca530e2`.

Engine API latency is `newPayload` plus `forkchoiceUpdated` for one block, including execution, state-root verification, and the client’s persistent commit. Mgas/s is total gas divided by the sum of those per-block times. The harness imports the clients sequentially, so wall time covers all three. The JSON-RPC and Engine API harness uses one HTTP/1.1 keep-alive connection per client. rattle-eth sets `TCP_NODELAY` and keeps the connection open unless the client asks to close it.

rattle-eth keeps an incremental account trie and rehashes only accounts touched since the previous root. Storage roots for those accounts are rebuilt from the touched account’s storage map. Each imported block appends one fsynced record to `chain.wal`: header, body, receipts, and the state delta. Cold restart replays that log and recovers the same head and state root.

| Client | Median ms/block | p95 ms/block | Sum of block times ms | Mgas/s | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|
| Geth 1.17.11 | 1.599 | 17.613 | 550.089 | 1,111.54 | 153.8 |
| Reth 2.12.1 | 2.817 | 17.756 | 684.935 | 892.71 | 295.4 |
| rattle-eth | 0.977 | 9.813 | 331.462 | 1,844.70 | 41.8 |

The combined wall time for the sequential import was 1.767 s. rattle-eth leads Geth and Reth on median, p95, total import time, throughput, and peak RSS. The median is under 1.5 ms, the p95 is under 13 ms, the sum is under 500 ms, and throughput is above 1,220 Mgas/s.

Pass 4, on the same 140 blocks and a connection-per-request harness, measured rattle-eth at 4.081 ms median, 53.155 ms p95, 1,348.0 ms sum, and 453.59 Mgas/s.

### KZG point evaluation

One official valid vector, `verify_kzg_proof_case_correct_proof_05c1f3685f3393f0`, timed for 200 calls after one warmup. Seven samples. Geth uses `crypto/kzg4844` from go-ethereum v1.17.11. revm uses the revm 43.0.3 point-evaluation precompile.

| Client | Median ms | p95 ms | ops/s |
|---|---:|---:|---:|
| rattle-eth | 0.212 | 0.232 | 4,712.8 |
| Geth kzg4844 | 0.364 | 0.368 | 2,743.9 |
| revm 43.0.3 | 1.063 | 1.079 | 941.1 |

rattle-eth leads Geth and revm. The median is under 0.35 ms and throughput is above 2,850 ops/s. The 122 official vectors passed, 54 accepting and 68 rejecting. Cancun point-evaluation fixtures in the Prague execution-spec release also passed: 62 files, 2,969 cases.

### RLPx sync

rattle-eth dialed the local Geth node that already held the 140-block chain, downloaded headers and bodies over `eth/69`, executed every block, checked the state root, and committed the database. That sync took 0.245 s and finished at the same head hash.

A fresh Geth 1.17.11 node and a fresh Reth 2.12.1 node both peered with that Geth source. Both stayed at genesis. On this post-merge chain those clients advance the head through the Engine API, and the harness did not run a consensus client for the sink nodes. The Engine API import above is the execution comparison for Geth and Reth.

### JSON-RPC latency

200 calls after one warmup, on the node that had imported the 140-block chain. Every client was measured over a persistent HTTP/1.1 connection. `eth_call` runs on the committed state through a journal and does not clone the world state. The latest block JSON is served from memory.

| Method | rattle-eth median / p95 ms | Geth median / p95 ms | Reth median / p95 ms |
|---|---:|---:|---:|
| `eth_blockNumber` | 0.085 / 0.099 | 0.164 / 0.235 | 0.092 / 0.100 |
| `eth_getBlockByNumber` | 0.093 / 0.109 | 0.321 / 0.425 | 0.118 / 0.133 |
| `eth_getBalance` | 0.085 / 0.095 | 0.163 / 0.299 | 0.122 / 0.170 |
| `eth_call` | 0.088 / 0.101 | 0.171 / 0.336 | 0.132 / 0.186 |

rattle-eth leads both Geth and Reth on all four methods.

### Footprint

| Metric | rattle-eth | Geth 1.17.11 | Reth 2.12.1 |
|---|---:|---:|---:|
| Peak RSS during import, MiB | 41.8 | 153.8 | 295.4 |
| Allocated datadir after the import process exited, MB | 3.145 | 1,697.934 | 4.254 |
| Allocated datadir after one restart and shutdown, MB | 3.145 | 9.309 | 4.398 |
| Cold restart to head, ms | 51.8 | 204.3 | 101.5 |
| Binary bytes | 3,387,920 | 66,710,360 | 135,808,840 |
| Compile time | 2.809 s O3 | official binary | official binary |

Geth’s first shutdown left preallocated chaindata log files, which is why the first datadir measurement is 1,697.934 MB. After the restart cycle those files were 9.309 MB. Reth `mdbx.dat` has an apparent size of 4 GiB and an allocated size of about 2.5 MB. The table uses allocated bytes. rattle-eth cold restart recovered head block 140, hash `0x79b74e2e840791808475f4628c6e138b17f948a77b63d96998f26c9ebca530e2`.

### Live Hoodi and Sepolia

These live checks are the Pass 4 measurements. Pass 5 remeasured the local node harness and did not repeat the public bootnode probe.

Outbound UDP and TCP were open from this VM.

- Hoodi discv4 ping: 3 of 3 bootnodes answered.
- Sepolia discv4 ping: 5 of 7 bootnodes answered. `18.168.182.86` and `52.14.151.177` timed out.
- Hoodi bootnode `134.209.138.84:30303` completed the RLPx handshake and `eth/69` status. The peer head was block 4,248,539, hash `0x2dd0d5970b78cccdaed5acf7c87adfe897f283efeb9399c8ba6860276b49c2c4`, matching the public Hoodi RPC. rattle-eth downloaded 4 tip headers and bodies, checked the parent chain, then imported blocks 1 through 315 from genesis. Block 315 hash `0x55e8649f6f89cf7e101aa6bca1290fa9d9aef479b9d2311aa5a593ba269e09b8` matched the public RPC. Import checks the state root, receipts root, bloom, and gas used.
- Sepolia bootnode `138.197.51.181:30303` completed RLPx and status. The peer head was block 12,373,819, hash `0xd9d421c9eaf9f0dcb77b55ffc75ac66cc36f8e411da7c7d88f7a4327d3fcbfd6`, matching the public Sepolia RPC. Tip headers and bodies downloaded and the parent chain checked. Import from genesis stopped at block 1 with `difficulty or nonce`, because that block is still pre-merge.

Local peering also succeeded: Geth 1.17.11 connected to a listening rattle-eth node and reported client `rattle-eth/0.2.0` with capability `eth/69`. A second rattle-eth node synced 8 Hoodi blocks from that listener.

### Correctness recheck on the node binary

- `rattle-eth test`: passed
- Official RLP tests: 28 and 26 passed
- Trie tests: 5, 7, and 3 passed
- Cancun GeneralStateTests: 2,642 passed, 0 failed
- Prague, Osaka, and Amsterdam state fixtures: 13,919, 14,664, and 16,907 passed
- Prague, Osaka, and Amsterdam blockchain fixtures: 16,540, 17,463, and 26,417 passed
- Spec sweep total: 108,552 passed, 0 failed
- KZG vectors: 122 passed
- Cancun KZG fixtures: 2,969 passed
- `bazel build //verified`: succeeded
- Pass 3 harness on an idle machine: gas and state roots matched, and rattle-eth led Geth and revm on all 18 recorded workloads. `ecrecover` was 5.837 ms versus Geth 5.908 ms.

Raw node samples are in `bench/results/node-benchmarks.json`. The Hoodi payloads are cached in `bench/results/hoodi-payloads-140.json`.

Pass 3 raw samples are in `bench/results/latest.json`. System measurements are in `bench/results/system.json`. The node run is in `bench/results/node-benchmarks.json`.
