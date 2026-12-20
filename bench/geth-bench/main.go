package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

type workloadFile struct {
	EVM []workload `json:"evm"`
}

type workload struct {
	Name    string            `json:"name"`
	Code    string            `json:"code"`
	Gas     uint64            `json:"gas"`
	Iters   uint64            `json:"iters"`
	Storage map[string]string `json:"storage"`
	Balance string            `json:"balance"`
	Callee  string            `json:"callee"`
	Data    string            `json:"data"`
}

type blockFile struct {
	Sender string                       `json:"sender"`
	Pre    map[string]blockAccount      `json:"pre"`
	Header map[string]string            `json:"header"`
	Txs    []string                     `json:"txs"`
}

type blockAccount struct {
	Nonce   string `json:"nonce"`
	Balance string `json:"balance"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: geth-bench <workloads.json> | geth-bench block <block.json> [iters]")
		os.Exit(1)
	}
	if os.Args[1] == "noop" {
		return
	}
	if os.Args[1] == "block" || os.Args[1] == "block-amsterdam" {
		path := "bench/block.json"
		if len(os.Args) > 2 {
			path = os.Args[2]
		}
		iters := uint64(20)
		if len(os.Args) > 3 {
			iters, _ = parseUint(os.Args[3])
		}
		benchBlock(path, iters, os.Args[1] == "block-amsterdam")
		return
	}
	if os.Args[1] == "features" {
		benchFeatures("bench/features.json")
		return
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var file workloadFile
	if err := json.Unmarshal(raw, &file); err != nil {
		panic(err)
	}
	override := uint64(0)
	if len(os.Args) > 2 {
		override, _ = parseUint(os.Args[2])
	}
	benchKeccak(20000)
	benchEcrecover(200)
	benchRLP(20000)
	benchMPT(1000)
	for _, w := range file.EVM {
		iters := w.Iters
		if override > 0 {
			iters = override
		}
		benchEVM(w, iters)
	}
}

func parseUint(s string) (uint64, error) {
	var n uint64
	_, err := fmt.Sscan(s, &n)
	return n, err
}

func benchKeccak(iters int) {
	data := bytes.Repeat([]byte{0x5a}, 1024)
	var acc byte
	start := time.Now()
	for i := 0; i < iters; i++ {
		h := crypto.Keccak256(data)
		acc ^= h[0]
	}
	ns := time.Since(start).Nanoseconds()
	mb := float64(iters) * 1024 / (float64(ns) / 1e9) / 1e6
	fmt.Printf("keccak-256-1k iters=%d total_ns=%d MB_s=%.2f acc=%d\n", iters, ns, mb, acc)
}

func benchEcrecover(iters int) {
	// Same signature rattle-eth prints for secret 0x123456789abcdef0 over keccak256("rattle-eth-bench").
	sig, err := hex.DecodeString("f828c2290e1d0555b1d318fa3976989cb8de2ecd6cb23cd18fde80d2eae1e6b4403b590905b87a49cdc560bc6afe3f8daab617aff5a31bb0d2e7eb18b50ce7c11c")
	if err != nil {
		panic(err)
	}
	// go-ethereum expects the recovery id in 0..3, while the printed v is 27 or 28.
	if sig[64] >= 27 {
		sig[64] -= 27
	}
	hash := crypto.Keccak256([]byte("rattle-eth-bench"))
	start := time.Now()
	var acc byte
	for i := 0; i < iters; i++ {
		pub, err := crypto.Ecrecover(hash, sig)
		if err != nil {
			panic(err)
		}
		acc ^= pub[0]
	}
	ns := time.Since(start).Nanoseconds()
	fmt.Printf("ecrecover iters=%d total_ns=%d ops_s=%.2f acc=%d\n", iters, ns, float64(iters)/(float64(ns)/1e9), acc)
}

func rlpItem() []interface{} {
	return []interface{}{
		uint64(1),
		bytes.Repeat([]byte{0x11}, 32),
		bytes.Repeat([]byte{0x22}, 64),
		big.NewInt(123456789),
	}
}

func benchRLP(iters int) {
	item := rlpItem()
	encoded, err := rlp.EncodeToBytes(item)
	if err != nil {
		panic(err)
	}
	var acc int
	start := time.Now()
	for i := 0; i < iters; i++ {
		e, err := rlp.EncodeToBytes(item)
		if err != nil {
			panic(err)
		}
		var decoded []interface{}
		if err := rlp.DecodeBytes(e, &decoded); err != nil {
			panic(err)
		}
		acc ^= len(e)
	}
	ns := time.Since(start).Nanoseconds()
	mb := float64(iters) * float64(len(encoded)) / (float64(ns) / 1e9) / 1e6
	fmt.Printf("rlp-encode-decode iters=%d total_ns=%d MB_s=%.2f acc=%d encoded=%x\n", iters, ns, mb, acc, encoded)
}

func benchMPT(n int) {
	disk := rawdb.NewMemoryDatabase()
	tdb := triedb.NewDatabase(disk, nil)
	tr := trie.NewEmpty(tdb)
	start := time.Now()
	for i := 0; i < n; i++ {
		var key [32]byte
		key[31] = byte(i)
		key[30] = byte(i >> 8)
		val, err := rlp.EncodeToBytes(uint64(i + 1))
		if err != nil {
			panic(err)
		}
		if err := tr.Update(key[:], val); err != nil {
			panic(err)
		}
	}
	root := tr.Hash()
	ns := time.Since(start).Nanoseconds()
	fmt.Printf("mpt-insert-root iters=%d total_ns=%d root=%x\n", n, ns, root)
}

func cancunConfig() *params.ChainConfig {
	cfg := *params.MergedTestChainConfig
	cfg.PragueTime = nil
	cfg.OsakaTime = nil
	cfg.AmsterdamTime = nil
	cfg.BogotaTime = nil
	return &cfg
}

func amsterdamConfig() *params.ChainConfig {
	cfg := *params.MergedTestChainConfig
	zero := uint64(0)
	cfg.ShanghaiTime = &zero
	cfg.CancunTime = &zero
	cfg.PragueTime = &zero
	cfg.OsakaTime = &zero
	cfg.AmsterdamTime = &zero
	cfg.BogotaTime = nil
	return &cfg
}

func benchFeatures(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var file workloadFile
	if err := json.Unmarshal(raw, &file); err != nil {
		panic(err)
	}
	for _, w := range file.EVM {
		benchEVMFork(w, w.Iters, amsterdamConfig())
	}
}

func benchEVM(w workload, iters uint64) {
	benchEVMFork(w, iters, cancunConfig())
}

func benchEVMFork(w workload, iters uint64, cfg *params.ChainConfig) {
	code, err := hex.DecodeString(w.Code)
	if err != nil {
		panic(err)
	}
	sender := common.HexToAddress("0x2222222222222222222222222222222222222222")
	target := common.HexToAddress("0x4444444444444444444444444444444444444444")
	callee := common.HexToAddress("0x5555555555555555555555555555555555555555")
	rules := cfg.Rules(big.NewInt(1), true, 1)

	mem := state.NewDatabaseForTesting()
	db, err := state.New(types.EmptyRootHash, mem)
	if err != nil {
		panic(err)
	}
	db.CreateAccount(sender)
	db.SetBalance(sender, uint256.MustFromDecimal("100000000000000000000"), tracing.BalanceChangeUnspecified)
	db.CreateAccount(target)
	db.SetCode(target, code, tracing.CodeChangeUnspecified)
	if w.Balance != "" {
		bal, _ := new(big.Int).SetString(w.Balance[2:], 16)
		db.SetBalance(target, uint256.MustFromBig(bal), tracing.BalanceChangeUnspecified)
	} else {
		db.SetBalance(target, uint256.NewInt(1_000_000_000_000), tracing.BalanceChangeUnspecified)
	}
	for slot, val := range w.Storage {
		db.SetState(target, common.HexToHash(slot), common.HexToHash(val))
	}
	if w.Callee != "" {
		calleeCode, err := hex.DecodeString(w.Callee)
		if err != nil {
			panic(err)
		}
		db.CreateAccount(callee)
		db.SetCode(callee, calleeCode, tracing.CodeChangeUnspecified)
	}
	root, err := db.Commit(rules, 0)
	if err != nil {
		panic(err)
	}

	var gasTotal uint64
	var nanos int64
	for i := uint64(0); i < iters; i++ {
		db, err = state.New(root, mem)
		if err != nil {
			panic(err)
		}
		block := vm.BlockContext{
			CanTransfer: core.CanTransfer,
			Transfer:    core.Transfer,
			GetHash:     func(uint64) common.Hash { return common.Hash{} },
			Coinbase:    common.Address{},
			GasLimit:    30_000_000,
			BlockNumber: big.NewInt(1),
			Time:        1,
			Difficulty:  big.NewInt(0),
			BaseFee:     big.NewInt(1),
			BlobBaseFee: big.NewInt(1),
			Random:      &common.Hash{},
		}
		evm := vm.NewEVM(block, db, cfg, vm.Config{})
		var data []byte
		if w.Data != "" {
			data, err = hex.DecodeString(w.Data)
			if err != nil {
				panic(err)
			}
		}
		msg := &core.Message{
			From:      sender,
			To:        &target,
			GasLimit:  w.Gas,
			GasPrice:  uint256.NewInt(1),
			GasFeeCap: uint256.NewInt(1),
			GasTipCap: uint256.NewInt(0),
			Value:     uint256.NewInt(0),
			Data:      data,
		}
		start := time.Now()
		res, err := core.ApplyMessage(evm, msg, nil)
		nanos += time.Since(start).Nanoseconds()
		if err != nil {
			panic(err)
		}
		if res.Err != nil {
			panic(res.Err)
		}
		used := res.MaxUsedGas
		if cfg.IsAmsterdam(big.NewInt(1), 1) {
			gasTotal += used
		} else if used >= 21000 {
			gasTotal += used - 21000
		} else {
			gasTotal += used
		}
	}
	secs := float64(nanos) / 1e9
	mgas := float64(gasTotal) / secs / 1e6
	fmt.Printf("evm-%s iters=%d total_ns=%d Mgas_s=%.3f gas=%d\n", w.Name, iters, nanos, mgas, gasTotal)
}

func benchBlock(path string, iters uint64, amsterdam bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var file blockFile
	if err := json.Unmarshal(raw, &file); err != nil {
		panic(err)
	}
	cfg := cancunConfig()
	label := "block-8-transfers"
	if amsterdam {
		cfg = amsterdamConfig()
		label = "block-8-amsterdam"
	} else if len(file.Txs) == 50 {
		label = "block-50-transfers"
	}
	rules := cfg.Rules(big.NewInt(1), true, 1)
	coinbase := common.HexToAddress(file.Header["coinbase"])
	var last common.Hash
	var gasTotal uint64
	var nanos int64
	for i := uint64(0); i < iters; i++ {
		mem := state.NewDatabaseForTesting()
		db, err := state.New(types.EmptyRootHash, mem)
		if err != nil {
			panic(err)
		}
		for addr, acc := range file.Pre {
			a := common.HexToAddress(addr)
			db.CreateAccount(a)
			bal, _ := new(big.Int).SetString(trim0x(acc.Balance), 16)
			db.SetBalance(a, uint256.MustFromBig(bal), tracing.BalanceChangeUnspecified)
		}
		if amsterdam {
			loadAmsterdamSystem(db)
		}
		header := &types.Header{
			ParentHash:  common.Hash{},
			UncleHash:   types.EmptyUncleHash,
			Coinbase:    coinbase,
			Root:        types.EmptyRootHash,
			TxHash:      types.EmptyTxsHash,
			ReceiptHash: types.EmptyReceiptsHash,
			Difficulty:  big.NewInt(0),
			Number:      big.NewInt(1),
			GasLimit:    30_000_000,
			Time:        1,
			Extra:       []byte{},
			BaseFee:     big.NewInt(1),
		}
		start := time.Now()
		gp := core.NewGasPool(header.GasLimit)
		blockCtx := vm.BlockContext{
			CanTransfer: core.CanTransfer,
			Transfer:    core.Transfer,
			GetHash:     func(uint64) common.Hash { return common.Hash{} },
			Coinbase:    coinbase,
			GasLimit:    header.GasLimit,
			BlockNumber: header.Number,
			Time:        header.Time,
			Difficulty:  header.Difficulty,
			BaseFee:     header.BaseFee,
			Random:      &common.Hash{},
		}
		if amsterdam {
			blockCtx.CostPerStateByte = params.CostPerStateByte
		}
		evm := vm.NewEVM(blockCtx, db, cfg, vm.Config{})
		var accessList *bal.ConstructionBlockAccessList
		if amsterdam {
			accessList = bal.NewConstructionBlockAccessList()
			core.ProcessBeaconBlockRoot(common.Hash{}, evm, accessList)
			core.ProcessParentBlockHash(common.Hash{}, evm, accessList)
		}
		var used uint64
		var logs []*types.Log
		for _, txhex := range file.Txs {
			rawTx, err := hex.DecodeString(trim0x(txhex))
			if err != nil {
				panic(err)
			}
			tx := new(types.Transaction)
			if err := tx.UnmarshalBinary(rawTx); err != nil {
				panic(err)
			}
			receipt, _, err := core.ApplyTransaction(context.Background(), evm, gp, db, header, tx)
			if err != nil {
				panic(err)
			}
			used = receipt.CumulativeGasUsed
			logs = append(logs, receipt.Logs...)
		}
		if amsterdam {
			if _, _, err := core.PostExecution(context.Background(), cfg, header.Number, header.Time, logs, nil, evm, uint32(len(file.Txs)+1)); err != nil {
				panic(err)
			}
		}
		last = db.IntermediateRoot(rules)
		nanos += time.Since(start).Nanoseconds()
		gasTotal += used
	}
	secs := float64(nanos) / 1e9
	mgas := float64(gasTotal) / secs / 1e6
	fmt.Printf("%s iters=%d total_ns=%d Mgas_s=%.3f gas=%d root=%x\n", label, iters, nanos, mgas, gasTotal, last)
}

func loadAmsterdamSystem(db *state.StateDB) {
	raw, err := os.ReadFile("bench/amsterdam-system.json")
	if err != nil {
		panic(err)
	}
	var contracts map[string]struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(raw, &contracts); err != nil {
		panic(err)
	}
	for addr, acc := range contracts {
		code, err := hex.DecodeString(trim0x(acc.Code))
		if err != nil {
			panic(err)
		}
		a := common.HexToAddress(addr)
		db.CreateAccount(a)
		db.SetNonce(a, 1, tracing.NonceChangeUnspecified)
		db.SetCode(a, code, tracing.CodeChangeUnspecified)
	}
}

func trim0x(s string) string {
	if len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X") {
		return s[2:]
	}
	return s
}
