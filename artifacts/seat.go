package artifacts

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// A seat is the name a share of a vault's key is bound to: the cb-mpc party
// name of one position in the vault. A seat outlives the signer holding it,
// so the signer on a seat can change while every account's shares stay
// bound to the same names.
//
// Every seat is one of two prefixes followed by a canonical lowercase,
// non-nil UUID:
//
//   - SeatPrefix ("urn:vks:seat:") names a seat created in its own right;
//   - "urn:vks:signer:" is the seat of a layout-1 participant, derived from
//     its signer id (PartyName), and a later version of such a vault keeps
//     those seats.
//
// Neither form can be confused with the party names cb-mpc treats
// specially: a seat is never "party<number>", an IP address or host:port.
const (
	SeatPrefix       = "urn:vks:seat:"
	signerSeatPrefix = partyNamePrefix
)

// NewSeat returns the seat named by id: SeatPrefix followed by the id.
func NewSeat(id uuid.UUID) string { return SeatPrefix + id.String() }

// ValidateSeat reports whether seat is SeatPrefix or "urn:vks:signer:"
// followed by exactly the canonical lowercase form of a non-nil UUID. Any
// other spelling of the same UUID is refused, so one seat has one name.
func ValidateSeat(seat string) error {
	var rest string

	switch {
	case strings.HasPrefix(seat, SeatPrefix):
		rest = seat[len(SeatPrefix):]
	case strings.HasPrefix(seat, signerSeatPrefix):
		rest = seat[len(signerSeatPrefix):]
	default:
		return fmt.Errorf("%w: seat %q has no seat prefix", ErrInvalid, seat)
	}

	id, err := uuid.Parse(rest)
	if err != nil || id.String() != rest {
		return fmt.Errorf("%w: seat %q does not end in a canonical lowercase UUID", ErrInvalid, seat)
	}

	if id == uuid.Nil {
		return fmt.Errorf("%w: seat %q names the nil UUID", ErrInvalid, seat)
	}

	return nil
}
