#!/usr/bin/env python3
"""Write the shared benchmark workloads used by every client."""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "workloads.json"


def hx(data: bytes) -> str:
    return data.hex()


def add_loop() -> bytes:
    return bytes.fromhex("600160010150" * 100 + "00")


def keccak_loop() -> bytes:
    return bytes.fromhex("602060002050" * 40 + "00")


def fib_loop() -> bytes:
    # a, b = 0, 1; repeat SWAP1 DUP2 ADD
    code = bytes.fromhex("60006001")
    code += bytes.fromhex("819001") * 32
    return code + b"\x00"


def sstore_loop() -> bytes:
    # count from 1 to 64, storing the counter in slot counter
    # counter = counter + 1; store counter at slot counter; loop while counter < 64
    return bytes.fromhex("60005b6001018080556040811060025700")


def erc20_loop() -> bytes:
    # 32 balance decrements of slot 0, starting from a funded slot
    # 32 decrements of slot 0, then STOP
    return bytes.fromhex("60005460019003600055" * 32 + "00")


def create_loop() -> bytes:
    # CREATE with empty init code, 8 times
    return bytes.fromhex("600060006000f050" * 8 + "00")


def call_loop() -> bytes:
    # CALL 0x55 with no value, 16 times. Callee returns 32 bytes.
    one = "6000600060006000600073" + "55" * 20 + "620f4240f150"
    return bytes.fromhex(one * 16 + "00")


def callee() -> bytes:
    return bytes.fromhex("600160005260206000f3")


def main() -> None:
    workloads = {
        "evm": [
            {"name": "add", "code": hx(add_loop()), "gas": 1_000_000, "iters": 400},
            {"name": "keccak", "code": hx(keccak_loop()), "gas": 1_000_000, "iters": 200},
            {"name": "fib", "code": hx(fib_loop()), "gas": 1_000_000, "iters": 400},
            {
                "name": "sstore",
                "code": hx(sstore_loop()),
                "gas": 2_000_000,
                "iters": 40,
                "storage": {"00": "00"},
            },
            {
                "name": "erc20",
                "code": hx(erc20_loop()),
                "gas": 2_000_000,
                "iters": 40,
                "storage": {"00": "01" * 32},
            },
            {
                "name": "create",
                "code": hx(create_loop()),
                "gas": 2_000_000,
                "iters": 40,
                "balance": "0x3635c9adc5dea00000",
            },
            {
                "name": "call",
                "code": hx(call_loop()),
                "gas": 2_000_000,
                "iters": 80,
                "callee": hx(callee()),
            },
        ]
    }
    OUT.write_text(json.dumps(workloads, indent=2) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
