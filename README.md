# rattle-eth

An Ethereum execution-layer client written in [Rattle](https://github.com/anthropics/rattle), Anthropic's Rust-like, dependently typed systems language.

This is a research implementation for correctness experiments and apples-to-apples benchmarking against Geth and Reth/revm. It is not a production node: there is no p2p stack, no persistent database, and no consensus client.

## What is implemented

- Keccak-256, SHA-256, RIPEMD-160
- secp256k1 ECDSA signing and public-key recovery (`ecrecover`)
- RLP encode/decode, including canonical-form checks
- Modified Merkle Patricia Trie, secure tries, ordered tries, empty-root constants
- Account/storage state and state-root computation
- Legacy, EIP-2930, EIP-1559, and EIP-4844 transaction decoding and sender recovery
- Cancun-era EVM interpreter: 256-bit arithmetic, memory expansion, gas, refunds, storage, transient storage, logs, `CREATE`/`CREATE2`, `CALL`/`CALLCODE`/`DELEGATECALL`/`STATICCALL`, `SELFDESTRUCT` (EIP-6780), `TLOAD`/`TSTORE`, `MCOPY`, `BLOBHASH`, `BLOBBASEFEE`
- `BLOCKHASH` returns a supplied ancestor hash inside the 256-block window, and zero otherwise
- Precompiles `0x01`–`0x09`: `ecrecover`, SHA-256, RIPEMD-160, identity, modexp (EIP-2565), bn256 add/mul/pairing, Blake2f
- Block header/receipt RLP, EIP-1559 base-fee accounting, receipts root, logs bloom
- State transition for a block of transactions, including nonce, fee, blob, initcode, and EOA-sender checks
- CLI for tests, primitives, EVM execution, GeneralStateTest JSON, block JSON, benchmarks, and a minimal JSON-RPC server
- AnTT contracts on stack/gas/memory helpers in `verified/`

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
rattle-eth block-fixture bench/block.json
rattle-eth block bench/block.json
rattle-eth rpc 127.0.0.1:8545
rattle-eth statetest tests/fixtures/example.json
```

## Tests

`rattle-eth test` checks Keccak/SHA-256/RIPEMD-160 known answers, RLP vectors, the empty trie root, the Ethereum wiki trie, U256 arithmetic, a tiny EVM program, CREATE address derivation, and `BLOCKHASH`.

`rattle-eth statetest` loads a GeneralStateTest-style JSON object. Posts with `expectException` must be rejected, and the pre-state root must be unchanged. A small allowlist accepts Geth 1.17.11 roots for Paris fixtures whose published hashes disagree with that Geth release.

On the O3 binary, the official checks were:

- `tests/official/rlptest.json`: 28 passed
- `tests/official/invalidRLPTest.json`: 26 passed
- `tests/official/trietest.json`, `trieanyorder.json`, and `trietest_secureTrie.json`: 5, 7, and 3 passed
- Cancun GeneralStateTests from `ethereum/tests`: 2,642 passed, 0 failed

`bazel build //verified` checked the AnTT contracts on the helper crate.

## Benchmarks

See [BENCHMARKS.md](BENCHMARKS.md) for machine specs, pinned client versions, methodology, and results.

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

`bazel build //verified` succeeded with the stage-5 compiler. The verdict and flags are recorded in `BENCHMARKS.md`.

## Gaps

- Precompile `0x0a` (KZG point evaluation) fails the call
- `BLOCKHASH` returns zero unless the caller supplies ancestor hashes; there is no chain database
- No persistent chain database or Engine API
- secp256k1 is a portable implementation, not constant-time, and recovery is much slower than Geth's assembly path
- JSON-RPC is a small subset over HTTP/1.1
- The EVM is an interpreter

## License

Apache-2.0
