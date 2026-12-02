package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
)

func TestAccountManifestValidateAcceptsTheDemoAccount(t *testing.T) {
	t.Parallel()

	require.NoError(t, demoAccountManifest().Validate())

	family, ok := demoAccountManifest().Family()
	require.True(t, ok)
	require.Equal(t, protocol.FamilyEVM, family)
}

func TestAccountManifestValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(m *artifacts.AccountManifest)
		want   error
	}{
		"unsupported version": {
			mutate: func(m *artifacts.AccountManifest) { m.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil account id": {
			mutate: func(m *artifacts.AccountManifest) { m.AccountID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"malformed vault hash": {
			mutate: func(m *artifacts.AccountManifest) { m.VaultHash = "sha256:short" },
			want:   artifacts.ErrInvalid,
		},
		"uppercase vault hash": {
			mutate: func(m *artifacts.AccountManifest) {
				m.VaultHash = "sha256:" + "AB" + m.VaultHash[len("sha256:")+2:]
			},
			want: artifacts.ErrInvalid,
		},
		"unknown address format": {
			mutate: func(m *artifacts.AccountManifest) { m.AddressFormat = "ethereum" },
			want:   artifacts.ErrUnsupported,
		},
		"script address format no single key derives": {
			mutate: func(m *artifacts.AccountManifest) {
				m.AddressFormat = protocol.AddressFormatP2WSH
			},
			want: artifacts.ErrUnsupported,
		},
		"suite the format does not use": {
			mutate: func(m *artifacts.AccountManifest) {
				m.Protocol.Suite = protocol.SuiteCBMPCEddsaMPACv1
			},
			want: artifacts.ErrUnsupported,
		},
		"curve disagrees with suite": {
			mutate: func(m *artifacts.AccountManifest) { m.Protocol.Curve = protocol.CurveEd25519 },
			want:   artifacts.ErrUnsupported,
		},
		"scheme disagrees with suite": {
			mutate: func(m *artifacts.AccountManifest) { m.Protocol.Scheme = protocol.SchemeEdDSAMPC },
			want:   artifacts.ErrUnsupported,
		},
		"backend version missing": {
			mutate: func(m *artifacts.AccountManifest) { m.Protocol.BackendVersion = "" },
			want:   artifacts.ErrInvalid,
		},
		"window does not open": {
			mutate: func(m *artifacts.AccountManifest) { m.ExpiresAtUnixMs = m.CreatedAtUnixMs - 1 },
			want:   artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := demoAccountManifest()
			tc.mutate(&m)

			err := m.Validate()
			require.Error(t, err)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// TestAccountManifestValidateAcceptsSolana proves the format/suite rule is a
// lookup rather than a hardcoded ECDSA assumption: an ed25519 format with its
// own suite validates.
func TestAccountManifestValidateAcceptsSolana(t *testing.T) {
	t.Parallel()

	manifest := demoAccountManifest()
	manifest.AddressFormat = protocol.AddressFormatSolana
	manifest.Protocol = artifacts.ProtocolBlock{
		Suite:          protocol.SuiteCBMPCEddsaMPACv1,
		Scheme:         protocol.SchemeEdDSAMPC,
		Curve:          protocol.CurveEd25519,
		Backend:        "cb-mpc-go",
		BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
	}

	require.NoError(t, manifest.Validate())
}

func TestAccountManifestHashCoversEveryField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(m *artifacts.AccountManifest){
		"version":         func(m *artifacts.AccountManifest) { m.Version++ },
		"account id":      func(m *artifacts.AccountManifest) { m.AccountID = testUUID(t, 7) },
		"vault hash":      func(m *artifacts.AccountManifest) { m.VaultHash = "sha256:" + m.VaultHash[len("sha256:")+1:] + "0" },
		"address format":  func(m *artifacts.AccountManifest) { m.AddressFormat = protocol.AddressFormatTron },
		"suite":           func(m *artifacts.AccountManifest) { m.Protocol.Suite = protocol.SuiteCBMPCEddsaMPACv1 },
		"backend version": func(m *artifacts.AccountManifest) { m.Protocol.BackendVersion = "cb-mpc/v0.2.2" },
		"key epoch":       func(m *artifacts.AccountManifest) { m.KeyEpoch++ },
		"created_at":      func(m *artifacts.AccountManifest) { m.CreatedAtUnixMs++ },
		"expires_at":      func(m *artifacts.AccountManifest) { m.ExpiresAtUnixMs++ },
	}

	baseline := demoAccountManifest().Hash()

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := demoAccountManifest()
			mutate(&m)

			require.NotEqual(t, baseline, m.Hash(),
				"mutating %s left the account manifest hash unchanged", name)
		})
	}
}

func TestAccountManifestDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want := demoAccountManifest()

	got, err := artifacts.DecodeAccountManifest(want.Canonical())
	require.NoError(t, err)
	require.Equal(t, want, *got)
	require.Equal(t, want.Hash(), got.Hash())
}

func TestAccountManifestDecodeRejects(t *testing.T) {
	t.Parallel()

	valid := demoAccountManifest().Canonical()

	foreign := demoAccountManifest()
	foreign.Version = 2

	_, err := artifacts.DecodeAccountManifest(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeAccountManifest(valid[:len(valid)-3])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeAccountManifest(append(append([]byte(nil), valid...), 0x01))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// TestAccountManifestDecodeDoesNotValidate states the division of labour the
// decoder's doc comment claims: bytes that decode are not bytes anyone has
// accepted.
func TestAccountManifestDecodeDoesNotValidate(t *testing.T) {
	t.Parallel()

	m := demoAccountManifest()
	m.AddressFormat = "ethereum"

	got, err := artifacts.DecodeAccountManifest(m.Canonical())
	require.NoError(t, err)
	require.ErrorIs(t, got.Validate(), artifacts.ErrUnsupported)
}

// accountManifestVectorFile mirrors testdata/vectors/account_manifest.json.
type accountManifestVectorFile struct {
	Note                string             `json:"note"`
	Manifest            accountVecManifest `json:"manifest"`
	CanonicalHex        string             `json:"canonical_hex"`
	AccountManifestHash string             `json:"account_manifest_hash"`
}

type accountVecManifest struct {
	Version         uint64             `json:"version"`
	AccountID       string             `json:"account_id"`
	VaultHash       string             `json:"vault_hash"`
	AddressFormat   string             `json:"address_format"`
	Protocol        accountVecProtocol `json:"protocol"`
	KeyEpoch        uint64             `json:"key_epoch"`
	CreatedAtUnixMs int64              `json:"created_at_unix_ms"`
	ExpiresAtUnixMs int64              `json:"expires_at_unix_ms"`
}

type accountVecProtocol struct {
	Suite          string `json:"suite"`
	Scheme         string `json:"scheme"`
	Curve          string `json:"curve"`
	Backend        string `json:"backend"`
	BackendVersion string `json:"backend_version"`
}

func TestAccountManifestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/account_manifest.json")
	require.NoError(t, err)

	var file accountManifestVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	got := artifacts.AccountManifest{
		Version:       file.Manifest.Version,
		AccountID:     uuid.MustParse(file.Manifest.AccountID),
		VaultHash:     file.Manifest.VaultHash,
		AddressFormat: protocol.AddressFormat(file.Manifest.AddressFormat),
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.Suite(file.Manifest.Protocol.Suite),
			Scheme:         protocol.Scheme(file.Manifest.Protocol.Scheme),
			Curve:          protocol.Curve(file.Manifest.Protocol.Curve),
			Backend:        file.Manifest.Protocol.Backend,
			BackendVersion: file.Manifest.Protocol.BackendVersion,
		},
		KeyEpoch:        file.Manifest.KeyEpoch,
		CreatedAtUnixMs: file.Manifest.CreatedAtUnixMs,
		ExpiresAtUnixMs: file.Manifest.ExpiresAtUnixMs,
	}

	require.NoError(t, got.Validate())
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.AccountManifestHash, got.Hash())
	require.Equal(t, demoVault().Hash(), got.VaultHash,
		"the vector names a vault no other fixture in this package describes")
	require.Equal(t, demoAccountManifest(), got,
		"the vector has drifted from the fixture every other test here uses")
}
