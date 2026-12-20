package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/ethereum/go-ethereum/crypto/kzg4844"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	iters := 200
	if len(os.Args) > 1 {
		if n, err := strconv.Atoi(os.Args[1]); err == nil {
			iters = n
		}
	}
	var commitment kzg4844.Commitment
	var proof kzg4844.Proof
	var point kzg4844.Point
	var claim kzg4844.Claim
	copy(commitment[:], mustHex("a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e"))
	copy(proof[:], mustHex("c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"))
	copy(point[:], mustHex("564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306"))
	copy(claim[:], mustHex("0000000000000000000000000000000000000000000000000000000000000002"))
	if err := kzg4844.VerifyProof(commitment, point, claim, proof); err != nil {
		fmt.Fprintf(os.Stderr, "fixture rejected: %v\n", err)
		os.Exit(1)
	}
	start := time.Now()
	ok := 0
	for i := 0; i < iters; i++ {
		if err := kzg4844.VerifyProof(commitment, point, claim, proof); err == nil {
			ok++
		}
	}
	nanos := time.Since(start).Nanoseconds()
	per := int64(0)
	if iters > 0 {
		per = nanos / int64(iters)
	}
	fmt.Printf("kzg: iters=%d total_ns=%d ns_per_op=%d ok=%d\n", iters, nanos, per, ok)
}
