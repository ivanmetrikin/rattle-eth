# rattle-eth

An Ethereum execution-layer client written in [Rattle](https://github.com/anthropics/rattle), Anthropic's Rust-like, dependently typed systems language.

This is a research implementation for correctness experiments and apples-to-apples benchmarking against Geth and Reth/revm. It is not a production node: there is no p2p stack, no persistent database, and no consensus client.

## What is implemented

- Keccak-256, SHA-256, RIPEMD-160
- secp256k1 ECDSA signing and public-key recovery (`ecrecover`)
- RLP encode/decode, including canonical-form checks
- Modified Merkle Patricia Trie, secure tries, ordered tries, empty-root constants
- Account/storage state and state-root computation
- Legacy, EIP-2930, EIP-1559, EIP-4844, and EIP-7702 transaction decoding and sender recovery
- Execution-layer rules from Cancun through Prague, Osaka, and Amsterdam (Glamsterdam)
- Cancun EVM: 256-bit arithmetic, memory expansion, gas, refunds, storage, transient storage, logs, `CREATE`/`CREATE2`, `CALL`/`CALLCODE`/`DELEGATECALL`/`STATICCALL`, `SELFDESTRUCT` (EIP-6780), `TLOAD`/`TSTORE`, `MCOPY`, `BLOBHASH`, `BLOBBASEFEE`
- Prague: EIP-7702 set-code transactions, EIP-2537 BLS12-381 precompiles, EIP-2935 historical block hashes, EIP-7623 calldata floor, and execution requests
- Osaka: `CLZ`, `P256VERIFY`, ModExp bounds and gas, the transaction gas cap, blob base-fee bounds, and the RLP block size limit
- Amsterdam: block-level access lists, `SLOTNUM`, `SWAPN`/`DUPN`/`EXCHANGE`, transfer logs, gas accounting without refunds, contract-size and intrinsic-gas updates, and the SELFDESTRUCT burn removal
- `BLOCKHASH` returns a supplied ancestor hash inside the 256-block window, and zero otherwise
- Precompiles `0x01`–`0x11` and `0x100`: `ecrecover`, SHA-256, RIPEMD-160, identity, modexp, bn256, Blake2f, BLS12-381, and P256VERIFY
- Block header/receipt RLP, EIP-1559 base-fee accounting, receipts root, logs bloom
- State transition for a block of transactions, including nonce, fee, blob, initcode, and EOA-sender checks
- CLI for tests, primitives, EVM execution, GeneralStateTest JSON, block JSON, benchmarks, and a minimal JSON-RPC server
- AnTT contracts on stack, gas, memory, `u64` carry, RLP, Keccak, jumpdest, and Amsterdam opcode and gas bounds in `verified/`

secp256k1 field arithmetic uses 4×64 limbs and Solinas reduction for `p = 2^256 - 2^32 - 977`. Inversion uses Bernstein-Yang safegcd. Scalar multiplication uses Jacobian coordinates, mixed Jacobian-affine addition, GLV decomposition, wNAF, a precomputed generator table, and Shamir's trick for `u1*G + u2*Q`. Block execution recovers senders with Montgomery batch inversion.

Keccak-256 uses an unrolled `keccak-f[1600]` with register-resident lanes, word-aligned absorption, and short paths for 32-byte, 64-byte, and 136-byte inputs.

## Requirements

- x86-64 Linux with AVX2
- A built Rattle compiler (see below)
- Bazelisk installed as `bazel`

Rattle currently targets x86-64 Linux only and links musl, not glibc.

The sources in `src/` are Rattle's Rust dialect (`.rs` files). The benchmark binary is the Rattle compiler's unproved O3 build of those sources. `rustc` can type-check the same files for development, and that build is not a Rattle measurement.

## Build the Rattle toolchain

```sh
git clone https://github.com/anthropics/rattle.git
cd rattle/antt && rustup target add x86_64-unknown-linux-musl
cd ../rattle && ./bootstrap.sh
```

The first bootstrap takes hours. The compiler is `rattle/build/rattle`.

Point this repository at that tree. `MODULE.bazel` currently expects `/opt/rattle-src/rattle`.

## Build rattle-eth

The compiler used for the recorded measurements is `/opt/rattle-src/rattle/build/rattle`.

Dev build:

```sh
scripts/build-rattle-eth.sh dev build/rattle-eth-dev
```

O3 whole-program build used for benchmarks:

```sh
scripts/build-rattle-eth.sh o3 build/rattle-eth
```

Both commands are unproved builds. They compile the standard library from source and pass `--edition rattle_eth/2021`.

Proved helper crate, including the standard library proofs it depends on:

```sh
bazel build //verified
```

`MODULE.bazel` points at `/opt/rattle-src/rattle`, and Bazel runs that tree's `build/rattle`.

## CLI

```sh
rattle-eth test
rattle-eth keccak 0x
rattle-eth evm 600260030160005260206000f3
rattle-eth bench primitives
rattle-eth bench workloads
rattle-eth bench block 20
rattle-eth bench block-large 20
rattle-eth bench features
rattle-eth bench block-amsterdam 20
rattle-eth block-fixture bench/block.json
rattle-eth large-block-fixture bench/block-large.json
rattle-eth block bench/block.json
rattle-eth rpc 127.0.0.1:8545
rattle-eth statetest tests/fixtures/example.json
```

## Tests

`rattle-eth test` checks Keccak/SHA-256/RIPEMD-160 known answers, RLP vectors, the empty trie root, the Ethereum wiki trie, U256 arithmetic, a tiny EVM program, CREATE address derivation, `BLOCKHASH`, and secp256k1 recovery edges: `v=27`/`v=28`, high-s, zero `r`/`s`, an invalid curve point, sign/recover roundtrips, and the 8-transfer fixture senders.

`rattle-eth statetest` loads a GeneralStateTest-style JSON object. Posts with `expectException` must be rejected, and the pre-state root must be unchanged. A small allowlist accepts Geth 1.17.11 roots for Paris fixtures whose published hashes disagree with that Geth release.

On the O3 binary, the official checks were:

- `tests/official/rlptest.json`: 28 passed
- `tests/official/invalidRLPTest.json`: 26 passed
- `tests/official/trietest.json`, `trieanyorder.json`, and `trietest_secureTrie.json`: 5, 7, and 3 passed
- Cancun GeneralStateTests from `ethereum/tests`: 2,642 passed, 0 failed
- Prague state fixtures: 13,919 passed; Osaka state fixtures: 14,664 passed; Amsterdam state fixtures: 16,907 passed
- Prague blockchain fixtures: 16,540 passed; Osaka blockchain fixtures: 17,463 passed; Amsterdam blockchain fixtures: 26,417 passed
- State roots for the Prague, Osaka, and Amsterdam state fixtures match Geth 1.17.11
- 8-transfer block root `c7d05c6ae04db76bad2d211c56d5cb0be60e493fc1d0f02db35011b6e4e75136`, matching Geth
- 50-transfer block root `93898888d1f5c3975e0c4faa43c4fa0bb04d2816f15bc885302841c542f49355`, matching Geth
- Amsterdam block root `08901f1801bc13c41e43f29cd13010e1765b73550d5d24c329d2d15b68296909`, matching Geth

Geth 1.17.11 rejects 6 Amsterdam blockchain cases whose official access-list hash rattle-eth accepts. Those cases are listed in `BENCHMARKS.md`.

`bazel build //verified` checked the AnTT contracts on the helper crate.

## Benchmarks

See [BENCHMARKS.md](BENCHMARKS.md) for machine specs, pinned client versions, methodology, and results.

On the recorded run, rattle-eth leads Geth 1.17.11 and revm 43.0.3 on all 7 Cancun EVM workloads, the Amsterdam feature benches, Keccak-256, RLP, MPT, `ecrecover`, and the 8-transfer, 50-transfer, and Amsterdam blocks. Keccak-256 is 586.51 MB/s. `ecrecover` is 34,191.52 ops/s. The 8-transfer block median is 6.314 ms, with the exact Geth state root.

```sh
python3 bench/run_benchmarks.py
```

## Formal verification

The execution client itself is compiled in Rattle's Rust dialect so integer overflow and bounds checks panic instead of becoming proof obligations. That dialect is still compiled by Rattle, but the binary used for benchmarks is an unproved build (`--unproved`). Rattle makes no semantic guarantee for unproved builds.

The crate `verified/` is written in plain Rattle with AnTT `requires`/`ensures` contracts for:

- EVM stack push/pop bounds (`STACK_LIMIT = 1024`)
- checked gas charging
- memory-word rounding, with a `requires` bound so `bytes + 31` cannot overflow
- the 63/64 call-gas rule
- `u64` add, subtract, and add-with-carry bounds
- RLP short-string header and payload bounds
- Keccak rate absorption and padding index bounds
- jump destination validity
- Amsterdam `DUPN` and `EXCHANGE` immediates, calldata-floor tokens, BAL item limits, and transaction gas bounds

`bazel build //verified` succeeded with the stage-5 compiler. The verdict and flags are recorded in `BENCHMARKS.md`. The timed client build compiles `src/main.rs` directly, so these proved helpers are checked separately from the O3 binary.

## Gaps

- Precompile `0x0a` (KZG point evaluation) fails the call
- `BLOCKHASH` returns zero unless the caller supplies ancestor hashes; there is no chain database
- No persistent chain database or Engine API
- secp256k1 recovery is variable-time. The recorded bench is 34,191.52 ops/s, ahead of Geth and short of 36,000 ops/s
- JSON-RPC is a small subset over HTTP/1.1
- The EVM is an interpreter

## License

Apache-2.0
