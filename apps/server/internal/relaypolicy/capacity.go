package relaypolicy

import "errors"

var (
	ErrInvalidCapacity  = errors.New("invalid relay profile capacity")
	ErrInvalidOccupancy = errors.New("invalid relay profile occupancy")
	ErrProfileLimit     = errors.New("relay profile capacity reached")
	ErrExternalLimit    = errors.New("relay external profile capacity reached")
)

// Tier classifies a profile by its live access bases. Multiple access grants or
// devices still count as one profile. Community status here requires a live,
// verified membership basis for this relay.
type Tier uint8

const (
	NoAccess Tier = iota
	ExternalAccess
	MemberAccess
)

type Capacity struct {
	TotalProfiles   int
	ReservedMembers int
}

type Occupancy struct {
	ActiveProfiles   int
	ExternalProfiles int
}

// CheckAdmission checks increases caused by issuing or activating access. The
// caller must count distinct active profiles and determine both tiers in the
// same write transaction as the grant change. Expiry, revocation and membership
// departures must take effect independently of this check.
func (capacity Capacity) CheckAdmission(count Occupancy, before, after Tier) error {
	if capacity.TotalProfiles < 0 || capacity.ReservedMembers < 0 ||
		capacity.ReservedMembers > capacity.TotalProfiles {
		return ErrInvalidCapacity
	}
	if count.ActiveProfiles < 0 || count.ExternalProfiles < 0 ||
		count.ExternalProfiles > count.ActiveProfiles || before > MemberAccess || after > MemberAccess ||
		(before == ExternalAccess && count.ExternalProfiles == 0) ||
		(before == MemberAccess && count.ExternalProfiles == count.ActiveProfiles) {
		return ErrInvalidOccupancy
	}

	if before == NoAccess && after != NoAccess && count.ActiveProfiles >= capacity.TotalProfiles {
		return ErrProfileLimit
	}
	if before != ExternalAccess && after == ExternalAccess &&
		count.ExternalProfiles >= capacity.TotalProfiles-capacity.ReservedMembers {
		return ErrExternalLimit
	}
	return nil
}
