# Benchmarks

Measured comparison of `rattle-eth` with Geth's execution packages and revm, the interpreter used by Reth. Every kept sample used the same inputs. Gas totals matched on every EVM and block workload, and the state roots that both sides compute matched Geth.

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
| rattle-eth | this repository, O3 whole-program unproved build | `build/rattle-eth`, 1,050,856 bytes |
| Rattle compiler | stage 5 bootstrap, sha256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` | `/opt/rattle-src/rattle/build/rattle` |
| Geth | 1.17.11-stable `8f1cb155` | official binary, plus `bench/geth-bench` against `go-ethereum` v1.17.11 |
| Reth | 2.12.1 `749867fe` | official binary, used for size and startup only |
| revm | 19.7.0 | `bench/revm-bench` release build, k256 0.13.4 for `ecrecover` |

Reth's node binary was not driven as an EVM harness. The Rust execution comparison is revm, which is the interpreter Reth uses.

## Methodology

1. Build `rattle-eth` with `rattle build --unproved -O3 --whole-program`. Geth and Reth are the official release binaries. revm and the Geth harness are release builds.
2. Use the same bytecode, calldata, prestate, and block fixture for every client.
3. Warm up once, then take 7 timed samples of each client's own inner loop. Report the median, and the p95 and p99 of those samples. With 7 samples, both p95 and p99 are the slowest sample.
4. Time only execution. State setup, StateDB commit, and database reopen happen outside the timer. The EVM gas totals exclude the 21,000 intrinsic gas.
5. Keep a sample only when gas matches. For the block fixtures and the MPT bench, also require the state root or trie root to match Geth.
6. Peak RSS is `ru_maxrss` from `wait4`. Cold startup is the median of process launches of a command that exits immediately: `rattle-eth help`, `geth-bench noop`, `revm-bench noop`, `geth version`, and `reth --version`.
7. Compilation time is wall time on this machine. Rattle times rebuild the standard library from source. The Go time uses a warm module cache. The revm time is a clean `cargo build --release`.
8. Throughput in MB/s is the timed byte count divided by the median wall time.

Workloads:

- Keccak-256 of 20,000 copies of a 1 KiB buffer.
- RLP encode and decode, 20,000 times, of the same 107-byte list. The encoding is `f86901a0...75bcd15`.
- 1,000 MPT inserts of 32-byte keys, then the root. The root is `4592ecc951d39fa181d64f1856551ef1b1aeec86b7f74d7aea926db88186a4ec`.
- `ecrecover`, 200 times, of one signature over `keccak256("rattle-eth-bench")`.
- EVM: ADD loop, KECCAK256 loop, Fibonacci-style ADD/SWAP, SSTORE loop, ERC-20-like SLOAD/SSTORE decrements, CREATE, and nested CALL.
- One Cancun block of 8 signed legacy transfers, executed 20 times, including sender recovery and, for rattle-eth and Geth, the state root.
- One Cancun block of 50 signed legacy transfers, alternating two recipients, executed 20 times, with the same root check.

## Correctness gates

| Check | Result |
|---|---|
| Built-in `rattle-eth test` | passed on the O3 binary, including secp256k1 edge cases |
| `rlptest.json` / `invalidRLPTest.json` | 28 / 0 and 26 / 0 |
| `trietest.json` / `trieanyorder.json` / secure trie | 5 / 0, 7 / 0, 3 / 0 |
| Cancun GeneralStateTests | 2,642 passed, 0 failed |
| secp256k1 edges | `v=27` and `v=28`, high-s, zero `r`/`s`, out-of-range `r` and recovery id, invalid curve `x`, public key, 11 sign/recover roundtrips, and all 8 fixture recoveries |
| Workload gas, rattle-eth vs Geth vs revm | identical on all 7 EVM workloads and both blocks |
| 8-transfer block state root | `c7d05c6ae04db76bad2d211c56d5cb0be60e493fc1d0f02db35011b6e4e75136` on rattle-eth and Geth |
| 50-transfer block state root | `93898888d1f5c3975e0c4faa43c4fa0bb04d2816f15bc885302841c542f49355` on rattle-eth and Geth |
| MPT root | identical on rattle-eth and Geth |

Five Paris fixtures publish roots that disagree with Geth 1.17.11. The client matches Geth on those posts, and the harness accepts that documented divergence. The Cancun posts used for the suite result are the Cancun entries.

## Change from the first pass

The first published pass is the baseline. This pass replaced the portable secp256k1 path and the Keccak permutation, then reran the same harness.

| Measurement | First pass | This pass |
|---|---:|---:|
| `ecrecover`, ops/s | 46.21 | 17,518.59 |
| 8-transfer block, median ms | 3,463.910 | 15.209 |
| Keccak-256, MB/s | 379.03 | 586.93 |
| KECCAK256 EVM loop, Mgas/s | 103.56 | 182.59 |
| EVM workloads led by rattle-eth | 6 / 7 | 7 / 7 |

## EVM throughput

Median Mgas/s is execution gas divided by median wall time. SSTORE and CREATE charge large amounts of gas for relatively little interpreter work, so their Mgas/s is much higher than the compute loops.

| Workload | Gas | rattle-eth Mgas/s | Geth Mgas/s | revm Mgas/s | rattle-eth median / p95 ms | Geth median / p95 ms | revm median / p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| ADD loop | 440,000 | 589.07 | 112.09 | 219.87 | 0.747 / 0.754 | 3.926 / 4.300 | 2.001 / 2.020 |
| KECCAK256 loop | 352,600 | 182.59 | 170.72 | 106.31 | 1.931 / 1.936 | 2.065 / 2.308 | 3.317 / 3.394 |
| Fibonacci ADD/SWAP | 117,600 | 296.31 | 37.53 | 75.97 | 0.397 / 0.406 | 3.133 / 3.418 | 1.548 / 1.580 |
| SSTORE loop | 56,665,720 | 85,415 | 17,177 | 63,942 | 0.663 / 0.693 | 3.299 / 3.495 | 0.886 / 0.911 |
| ERC-20-like storage | 467,200 | 1,948.49 | 431.98 | 1,219.38 | 0.240 / 0.247 | 1.082 / 1.157 | 0.383 / 0.397 |
| CREATE | 10,243,520 | 44,839 | 7,764 | 17,839 | 0.228 / 0.233 | 1.319 / 1.627 | 0.574 / 0.602 |
| Nested CALL | 380,480 | 803.23 | 229.91 | 406.30 | 0.474 / 0.509 | 1.655 / 1.961 | 0.936 / 0.967 |

On these interpreter workloads, the Rattle O3 build leads Geth and revm on all 7 workloads, including the KECCAK256 loop.

## Block execution

The block timer includes sender recovery, transaction execution, and, for rattle-eth and Geth, the post-state root. revm's block bench checks gas and the sender nonce and does not compute an MPT state root.

### 8 transfers, 20 executions

| Client | Median ms | p95 ms | p99 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---:|---|
| rattle-eth | 15.209 | 15.322 | 15.322 | 220.92 | matches Geth |
| Geth | 7.134 | 7.437 | 7.437 | 471.00 | `c7d05c6a…5136` |
| revm | 23.167 | 25.136 | 25.136 | 145.03 | not computed |

rattle-eth finishes this block ahead of revm. Geth remains ahead. The 20-block median is 15.209 ms, and the 10 ms target for this fixture is still open. Sender recovery is still the largest part of the interval: the repeated-signature `ecrecover` bench is 17,519 ops/s, and the eight fixture signatures change on every recovery.

### 50 transfers, 20 executions

| Client | Median ms | p95 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---|
| rattle-eth | 97.164 | 97.404 | 216.13 | matches Geth |
| Geth | 42.832 | 43.172 | 490.28 | `93898888…9355` |
| revm | 145.445 | 146.217 | 144.38 | not computed |

Gas for the 20 executions is 21,000,000 on every client. rattle-eth is ahead of revm and behind Geth on this larger block as well.

## Primitives

| Primitive | rattle-eth | Geth | revm |
|---|---:|---:|---:|
| Keccak-256, MB/s | 586.93 | 475.64 | 457.27 |
| Keccak median / p95 ms | 34.894 / 35.073 | 43.058 / 44.209 | 44.788 / 46.028 |
| RLP encode+decode, MB/s | 842.68 | 115.80 | not measured |
| RLP median / p95 ms | 2.540 / 2.565 | 18.479 / 18.671 | not measured |
| MPT 1,000 inserts + root, ms | 0.331 | 0.486 | not measured |
| MPT p95 ms | 0.339 | 0.746 | not measured |
| `ecrecover`, ops/s | 17,518.59 | 33,961.15 | 7,265.19 |
| `ecrecover` median / p95 ms | 11.416 / 11.428 | 5.889 / 5.918 | 27.529 / 27.740 |

revm has no RLP or MPT implementation in this harness. The RLP payload length used for MB/s is 107 bytes, the encoded size printed by the Geth harness. Keccak-256 is above 500 MB/s and ahead of both reference clients. `ecrecover` is ahead of revm and behind Geth.

## System metrics

| Metric | rattle-eth | Geth | Reth | revm bench |
|---|---:|---:|---:|---:|
| Client binary bytes | 1,050,856 | 66,710,360 | 135,808,840 | 2,394,736 bench binary |
| Peak RSS, KiB, same workload command | 13,172 | 22,096 for `geth-bench` | 44,792 for `reth --version` | 13,172 |
| Cold startup median | 0.179 ms | 20.303 ms for `geth version` | 7.832 ms | 0.535 ms for the bench `noop` |
| Compile time | 0.579 s dev, 1.411 s O3 | official binary; harness `go build` 0.928 s | official binary | clean release 14.974 s |

`geth-bench` and `revm-bench` are harnesses, not the full clients. Their RSS and startup are the numbers for the timed EVM process. Full Geth and Reth RSS and startup are the `version` commands.

The proof-checked `bazel build //verified` took 414 s on a Bazel cache that already held the standard-library proof actions from the previous attempt. The expanded helper crate in this pass completed `bazel build //verified` successfully.

A `rustc -C opt-level=3` build of the same `.rs` sources took 7.564 s. That binary is a dialect check, not a Rattle measurement.

## Formal verification

| Module | Dialect | What was checked | Result |
|---|---|---|---|
| `src/*.rs` | Rattle Rust dialect | compiled with `--unproved` | no theorem; used for tests and benchmarks |
| `verified/src/lib.rt` | plain Rattle | `bazel build //verified` with the stage-5 compiler | succeeded |
| `verified/specs/Lib.antt` | AnTT | contracts of the helper crate | succeeded |
| standard library crates under `//verified` | Rattle library | contracts, theorems, and typing | succeeded as dependencies of `//verified` |

The proved helpers are:

- `stack_can_push`: `ensures` that the result equals `len < 1024`
- `stack_can_pop`: `ensures` that the result equals `n <= len`
- `gas_charge`: `ensures` that `Some left` means `gas = cost + left`, and `None` means `gas < cost`
- `memory_words`: `requires` that `bytes <= 2^64 - 32`, and `ensures` that the result equals `(bytes + 31) / 32`
- `all_but_one_64th`: `ensures` that the result equals `gas - gas / 64`
- `u64_add_fits`: `ensures` that the result equals `a <= 2^64 - 1 - b`
- `u64_sub_fits`: `ensures` that the result equals `b <= a`
- `u64_add_carry_fits`: `requires` that `carry <= 1`, and `ensures` that the sum with carry fits in `u64`
- `rlp_short_string`: `ensures` that the result equals `header < 128`
- `rlp_short_payload`: `requires` a short-string header in `128..184`, and `ensures` that the payload length is `header - 128` and less than 56
- `keccak_absorb_fits`: `requires` that `filled <= 136`, and `ensures` that `take` fits in the remaining rate
- `keccak_pad_index`: `requires` that `filled < 136`, and `ensures` that the pad index equals `filled` and is inside the rate
- `jumpdest_ok`: `ensures` that the destination is marked and inside the code

The execution client itself stays in the Rust dialect, where overflow and bounds checks panic. The benchmark build compiles `src/main.rs` as one unproved crate, so the proved helpers are checked on their own and are not linked into the timed binary. Rattle's documentation says an unproved build carries no semantic guarantee. The benchmark binary is that unproved O3 build.

## Gaps

- Precompile `0x0a`, KZG point evaluation, fails the call. Cancun GeneralStateTests that need a successful KZG check are outside the 2,642 fixtures run here, or they expect failure.
- `BLOCKHASH` returns a supplied ancestor hash inside the 256-block window, and zero when no ancestor hashes are supplied. There is no chain database.
- There is no persistent database, p2p stack, or Engine API.
- JSON-RPC is a small HTTP/1.1 subset. `eth_chainId` returns `0x1` on the O3 binary.
- secp256k1 uses 4×64-limb field arithmetic, Jacobian coordinates, GLV decomposition, width-5 wNAF, and a precomputed generator table. Recovery is 17,519 ops/s, against 33,961 ops/s for Geth and 7,265 ops/s for k256. The 8-transfer block median is 15.209 ms, against 7.134 ms for Geth and 23.167 ms for revm. Recovery is variable-time.
- The EVM is an interpreter.
- RLP quantities in JSON may have an odd number of hex digits. `u256_from_hex` left-pads those quantities before decoding.

Raw samples are in `bench/results/latest.json`. System measurements are in `bench/results/system.json`.
