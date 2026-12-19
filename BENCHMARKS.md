# Benchmarks

Measured comparison of `rattle-eth` with Geth's execution packages and revm, the interpreter used by Reth. Every kept sample used the same inputs. Gas totals matched on every EVM and block workload, and the state roots that both sides compute matched Geth.

## Machine

| Item | Value |
|---|---|
| CPU | Intel Xeon Processor, family 6 model 173, 4 cores / 4 threads, KVM |
| ISA | x86_64, AVX2, AVX-512 |
| OS | Linux 6.12.120+, Ubuntu guest |
| RAM | 16,387,308 kB `MemTotal` |
| Date | 2026-12-19 |

Full `lscpu` output is in `bench/results/machine.txt`. The harness ran after the Rattle bootstrap and the proof build had finished, on an otherwise idle machine.

## Pinned clients

| Client | Version | What was timed |
|---|---|---|
| rattle-eth | this repository, O3 whole-program unproved build | `build/rattle-eth`, 823,968 bytes |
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
5. Keep a sample only when gas matches. For the block fixture and the MPT bench, also require the state root or trie root to match Geth.
6. Peak RSS is `ru_maxrss` from `wait4`. Cold startup is the median of 11 process launches of a command that exits immediately: `rattle-eth help`, `geth-bench noop`, `revm-bench noop`, `geth version`, and `reth --version`.
7. Compilation time is wall time on this machine. Rattle times rebuild the standard library from source. The Go time uses a warm module cache. The revm time is a clean `cargo build --release`.

Workloads:

- Keccak-256 of 20,000 copies of a 1 KiB buffer.
- RLP encode and decode, 20,000 times, of the same 107-byte list. The encoding is `f86901a0...75bcd15`.
- 1,000 MPT inserts of 32-byte keys, then the root. The root is `4592ecc951d39fa181d64f1856551ef1b1aeec86b7f74d7aea926db88186a4ec`.
- `ecrecover`, 200 times, of one signature over `keccak256("rattle-eth-bench")`.
- EVM: ADD loop, KECCAK256 loop, Fibonacci-style ADD/SWAP, SSTORE loop, ERC-20-like SLOAD/SSTORE decrements, CREATE, and nested CALL.
- One Cancun block of 8 signed legacy transfers, executed 20 times, including sender recovery and, for rattle-eth and Geth, the state root.

## Correctness gates

| Check | Result |
|---|---|
| Built-in `rattle-eth test` | passed on the O3 binary |
| `rlptest.json` / `invalidRLPTest.json` | 28 / 0 and 26 / 0 |
| `trietest.json` / `trieanyorder.json` / secure trie | 5 / 0, 7 / 0, 3 / 0 |
| Cancun GeneralStateTests | 2,642 passed, 0 failed |
| Workload gas, rattle-eth vs Geth vs revm | identical on all 7 EVM workloads and the block |
| Block state root | `c7d05c6ae04db76bad2d211c56d5cb0be60e493fc1d0f02db35011b6e4e75136` on rattle-eth and Geth |
| MPT root | identical on rattle-eth and Geth |

Five Paris fixtures publish roots that disagree with Geth 1.17.11. The client matches Geth on those posts, and the harness accepts that documented divergence. The Cancun posts used for the suite result are the Cancun entries.

## EVM throughput

Median Mgas/s is execution gas divided by median wall time. SSTORE and CREATE charge large amounts of gas for relatively little interpreter work, so their Mgas/s is much higher than the compute loops.

| Workload | Gas | rattle-eth Mgas/s | Geth Mgas/s | revm Mgas/s | rattle-eth median / p95 ms | Geth median / p95 ms | revm median / p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| ADD loop | 440,000 | 349.31 | 108.34 | 219.96 | 1.260 / 1.280 | 4.061 / 4.313 | 2.000 / 2.035 |
| KECCAK256 loop | 352,600 | 103.56 | 169.89 | 105.73 | 3.405 / 3.425 | 2.075 / 3.357 | 3.335 / 3.370 |
| Fibonacci ADD/SWAP | 117,600 | 319.76 | 36.47 | 75.84 | 0.368 / 0.370 | 3.224 / 3.929 | 1.551 / 1.599 |
| SSTORE loop | 56,665,720 | 77,359 | 17,124 | 64,412 | 0.733 / 0.752 | 3.309 / 4.147 | 0.880 / 0.890 |
| ERC-20-like storage | 467,200 | 1,783.96 | 453.47 | 1,270.91 | 0.262 / 0.271 | 1.030 / 1.193 | 0.368 / 0.381 |
| CREATE | 10,243,520 | 36,573 | 7,670 | 17,977 | 0.280 / 0.287 | 1.335 / 1.421 | 0.570 / 0.578 |
| Nested CALL | 380,480 | 638.31 | 228.60 | 410.25 | 0.596 / 0.610 | 1.664 / 1.973 | 0.927 / 0.951 |

On these interpreter workloads, the Rattle O3 build is ahead of Geth and revm on ADD, Fibonacci, SSTORE, ERC-20 storage, CREATE, and CALL. Geth is ahead on the KECCAK256 loop. revm is close to rattle-eth on that loop.

## Block execution

The block timer includes sender recovery, transaction execution, and, for rattle-eth and Geth, the post-state root. revm's block bench checks gas and the sender nonce and does not compute an MPT state root.

| Client | Median ms | p95 ms | p99 ms | Median Mgas/s | Root |
|---|---:|---:|---:|---:|---|
| rattle-eth | 3,463.910 | 3,506.648 | 3,506.648 | 0.970 | matches Geth |
| Geth | 7.049 | 7.096 | 7.096 | 476.660 | `c7d05c6a…5136` |
| revm | 23.256 | 30.784 | 30.784 | 144.477 | not computed |

rattle-eth's block time is dominated by `ecrecover`. Twenty blocks of eight recoveries are 160 recoveries. At 46.21 recoveries/s that is about 3.46 s, which matches the measured block median. The EVM and state-root work is a small part of that interval.

## Primitives

| Primitive | rattle-eth | Geth | revm |
|---|---:|---:|---:|
| Keccak-256, MB/s | 379.03 | 474.55 | 454.17 |
| Keccak median / p95 ms | 54.032 / 55.499 | 43.157 / 43.358 | 45.093 / 46.388 |
| RLP encode+decode, MB/s | 831.18 | 111.69 | not measured |
| RLP median / p95 ms | 2.575 / 2.826 | 19.160 / 22.906 | not measured |
| MPT 1,000 inserts + root, ms | 0.375 | 0.502 | not measured |
| MPT p95 ms | 0.386 | 0.631 | not measured |
| `ecrecover`, ops/s | 46.21 | 33,863 | 7,262 |
| `ecrecover` median / p95 ms | 4,327.818 / 4,334.235 | 5.906 / 5.935 | 27.539 / 30.277 |

revm has no RLP or MPT implementation in this harness. The RLP payload length used for MB/s is 107 bytes, the encoded size printed by the Geth harness.

## System metrics

| Metric | rattle-eth | Geth | Reth | revm bench |
|---|---:|---:|---:|---:|
| Client binary bytes | 823,968 | 66,710,360 | 135,808,840 | 2,394,736 bench binary |
| Peak RSS, KiB, same workload command | 12,696 | 18,060 for `geth-bench` | 45,480 for `reth --version` | 12,696 |
| Cold startup median | 0.140 ms | 20.295 ms for `geth version` | 7.772 ms | 0.555 ms for the bench `noop` |
| Compile time | 0.511 s dev, 1.141 s O3 | official binary; harness `go build` 0.928 s | official binary | clean release 14.974 s |

`geth-bench` and `revm-bench` are harnesses, not the full clients. Their RSS and startup are the numbers for the timed EVM process. Full Geth and Reth RSS and startup are the `version` commands.

The proof-checked `bazel build //verified` took 414 s on a Bazel cache that already held the standard-library proof actions from the previous attempt. That earlier attempt took 1,188 s and failed on one unproved overflow goal, which was then given a `requires` bound.

A `rustc -C opt-level=3` build of the same `.rs` sources took 1.868 s. That binary is a dialect check, not a Rattle measurement.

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

The execution client itself stays in the Rust dialect, where overflow and bounds checks panic. Rattle's documentation says an unproved build carries no semantic guarantee. The benchmark binary is that unproved O3 build.

## Gaps

- Precompile `0x0a`, KZG point evaluation, fails the call. Cancun GeneralStateTests that need a successful KZG check are outside the 2,642 fixtures run here, or they expect failure.
- `BLOCKHASH` returns a supplied ancestor hash inside the 256-block window, and zero when no ancestor hashes are supplied. There is no chain database.
- There is no persistent database, p2p stack, or Engine API.
- JSON-RPC is a small HTTP/1.1 subset. `eth_chainId` returns `0x1` on the O3 binary.
- secp256k1 is a portable Jacobian implementation. Recovery is about 46 ops/s, against about 33,900 ops/s for Geth and 7,300 ops/s for k256. It is not constant-time.
- The EVM is an interpreter.
- RLP quantities in JSON may have an odd number of hex digits. `u256_from_hex` left-pads those quantities before decoding.

Raw samples are in `bench/results/latest.json`. System measurements are in `bench/results/system.json`.
