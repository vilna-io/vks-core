package artifacts_test

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

// TestCertificateFileRoundTripsWithAcceptances is what the container exists
// for: Canonical drops the acceptances by design, and a file that dropped
// them would read back as a certificate failing checks 14 and 15.
func TestCertificateFileRoundTripsWithAcceptances(t *testing.T) {
	t.Parallel()

	want := demoCertificate(t)

	got, err := artifacts.DecodeAccountCertificateFile(want.EncodeFile())
	require.NoError(t, err)

	require.Equal(t, hex.EncodeToString(want.Canonical()), hex.EncodeToString(got.Canonical()))
	require.Equal(t, want.Hash(), got.Hash())
	require.Len(t, got.Acceptances, len(want.Acceptances))
	require.True(t, got.Verify(verifySet()).OK(), "a certificate read back from its own file must verify")
	require.Equal(t, hex.EncodeToString(want.EncodeFile()), hex.EncodeToString(got.EncodeFile()))
}

func TestCertificateFileRejects(t *testing.T) {
	t.Parallel()

	valid := demoCertificate(t).EncodeFile()

	t.Run("foreign container version", func(t *testing.T) {
		t.Parallel()

		// The container's first field is its version, encoded as eight
		// big-endian bytes behind a one-byte length prefix that follows the
		// one-byte field count. Rewriting it in place is what a hostile
		// producer of a "version 2 container" would send.
		foreign := append([]byte(nil), valid...)
		binary.BigEndian.PutUint64(foreign[2:10], 2)

		_, err := artifacts.DecodeAccountCertificateFile(foreign)
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("foreign nested certificate version", func(t *testing.T) {
		t.Parallel()

		// Layout 2 is supported; the next layout is not.
		foreign := demoCertificate(t)
		foreign.Version = 3

		_, err := artifacts.DecodeAccountCertificateFile(foreign.EncodeFile())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeAccountCertificateFile(valid[:len(valid)-1])
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})

	t.Run("trailing bytes", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeAccountCertificateFile(append(append([]byte(nil), valid...), 0x00))
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeAccountCertificateFile(nil)
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})
}

// TestCertificateFileVersionIsNotTheCertificateVersion states the separation
// the container's own doc comment claims: the framing and the artifact are
// versioned for different reasons.
func TestCertificateFileVersionIsNotTheCertificateVersion(t *testing.T) {
	t.Parallel()

	container := demoCertificate(t).EncodeFile()

	require.Equal(t, uint64(1), binary.BigEndian.Uint64(container[2:10]),
		"the container's first field is its own version")
	require.Equal(t, artifacts.CertificateFileVersion,
		binary.BigEndian.Uint64(container[2:10]))
}

// certificateFileVectorFile mirrors testdata/vectors/certificate_file.json.
type certificateFileVectorFile struct {
	Note              string   `json:"note"`
	ContainerVersion  uint64   `json:"container_version"`
	CertificateHash   string   `json:"certificate_hash"`
	AcceptanceSigners []string `json:"acceptance_signer_ids"`
	ContainerHex      string   `json:"container_hex"`
}

func TestCertificateFileVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/certificate_file.json")
	require.NoError(t, err)

	var file certificateFileVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	cert := demoCertificate(t)

	require.Equal(t, artifacts.CertificateFileVersion, file.ContainerVersion)
	require.Equal(t, cert.Hash(), file.CertificateHash)
	require.Equal(t, signerIDsOfAcceptances(cert), parseIDs(t, file.AcceptanceSigners))
	require.Equal(t, file.ContainerHex, hex.EncodeToString(cert.EncodeFile()))

	// The recorded container must also read back as a verifying certificate:
	// the bytes are the artifact, not a description of it.
	got, err := artifacts.DecodeAccountCertificateFile(mustDecodeHex(t, file.ContainerHex))
	require.NoError(t, err)
	require.True(t, got.Verify(verifySet()).OK())
}
