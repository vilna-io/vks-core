module github.com/vilna-io/vks-core/chain/evm

go 1.27.2

// Reused during the public-repository migration with different source content.
retract v0.1.0

require (
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1
	github.com/ethereum/go-ethereum v1.17.11
	github.com/google/uuid v1.6.0
	github.com/holiman/uint256 v1.3.2
	github.com/stretchr/testify v1.12.1
	github.com/vilna-io/cryptostd/caip v0.2.0
	github.com/vilna-io/cryptostd/evm v0.4.0
	github.com/vilna-io/vks-core v0.10.0
	github.com/vilna-io/vks-core/chaintest v0.5.0
	go.uber.org/goleak v1.3.0
)

require (
	github.com/0xPolygonHermez/zisk/ziskasm/lang/go v0.0.0-20261103142117-f557332704da // indirect
	github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime v0.0.0-20261023034211-62acdd5cfaff // indirect
	github.com/bits-and-blooms/bitset v1.30.0 // indirect
	github.com/btcsuite/btcd/btcec/v2 v2.5.1 // indirect
	github.com/consensys/gnark-crypto v0.22.0 // indirect
	github.com/crate-crypto/go-eth-kzg v1.5.0 // indirect
	github.com/ethereum/c-kzg-4844/v2 v2.1.8 // indirect
	github.com/supranational/blst v0.3.17 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
