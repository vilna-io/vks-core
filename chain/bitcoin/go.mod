module github.com/vilna-io/vks-core/chain/bitcoin

go 1.27.2

require (
	github.com/btcsuite/btcd v0.27.0
	github.com/btcsuite/btcd/address/v2 v2.0.1
	github.com/btcsuite/btcd/btcec/v2 v2.5.1
	github.com/btcsuite/btcd/btcutil/v2 v2.0.2
	github.com/btcsuite/btcd/chaincfg/v2 v2.0.0
	github.com/btcsuite/btcd/chainhash/v2 v2.0.0
	github.com/btcsuite/btcd/txscript/v2 v2.0.1
	github.com/btcsuite/btcd/wire/v2 v2.0.2
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1
	github.com/stretchr/testify v1.12.1
	github.com/vilna-io/cryptostd/bitcoin v0.3.0
	github.com/vilna-io/cryptostd/caip v0.2.0
	github.com/vilna-io/vks-core v0.10.0
	github.com/vilna-io/vks-core/chaintest v0.5.0
	go.uber.org/goleak v1.3.0
)

require (
	github.com/aead/siphash v1.0.1 // indirect
	github.com/btcsuite/btclog v1.0.0 // indirect
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/ethereum/go-ethereum v1.17.11 // indirect
	github.com/kkdai/bstream v1.0.0 // indirect
	github.com/stretchr/objx v0.8.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
