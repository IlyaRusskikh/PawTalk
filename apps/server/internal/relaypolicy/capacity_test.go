package relaypolicy

import (
	"errors"
	"testing"
)

func TestCheckProfileAdmission(t *testing.T) {
	capacity := Capacity{TotalProfiles: 3, ReservedMembers: 1}
	cases := []struct {
		name          string
		count         Occupancy
		before, after Tier
		want          error
	}{
		{"new external profile with space", Occupancy{1, 1}, NoAccess, ExternalAccess, nil},
		{"external may not occupy member reserve", Occupancy{2, 2}, NoAccess, ExternalAccess, ErrExternalLimit},
		{"member can occupy the reserved slot", Occupancy{2, 2}, NoAccess, MemberAccess, nil},
		{"member cannot exceed total limit", Occupancy{3, 2}, NoAccess, MemberAccess, ErrProfileLimit},
		{"external cannot exceed total with free external quota", Occupancy{3, 1}, NoAccess, ExternalAccess, ErrProfileLimit},
		{"extra device or grant for existing external profile", Occupancy{3, 2}, ExternalAccess, ExternalAccess, nil},
		{"extra device or grant for existing member", Occupancy{3, 2}, MemberAccess, MemberAccess, nil},
		{"verified member basis frees an external slot", Occupancy{3, 2}, ExternalAccess, MemberAccess, nil},
		{"new external access while over new limit", Occupancy{4, 3}, NoAccess, ExternalAccess, ErrProfileLimit},
		{"existing profile still counted once while over limit", Occupancy{4, 3}, ExternalAccess, ExternalAccess, nil},
		{"invalid member occupancy", Occupancy{2, 2}, MemberAccess, MemberAccess, ErrInvalidOccupancy},
		{"invalid external occupancy", Occupancy{1, 0}, ExternalAccess, ExternalAccess, ErrInvalidOccupancy},
		{"invalid count relationship", Occupancy{1, 2}, NoAccess, MemberAccess, ErrInvalidOccupancy},
		{"invalid access tier", Occupancy{}, NoAccess, Tier(255), ErrInvalidOccupancy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := capacity.CheckAdmission(c.count, c.before, c.after); !errors.Is(err, c.want) {
				t.Fatalf("CheckAdmission() = %v, want %v", err, c.want)
			}
		})
	}
}

func TestCheckProfileAdmissionDisabledCapacity(t *testing.T) {
	tests := []struct {
		capacity Capacity
		want     error
	}{
		{Capacity{TotalProfiles: -1}, ErrInvalidCapacity},
		{Capacity{TotalProfiles: 1, ReservedMembers: -1}, ErrInvalidCapacity},
		{Capacity{TotalProfiles: 1, ReservedMembers: 2}, ErrInvalidCapacity},
		{Capacity{}, ErrProfileLimit},
		{Capacity{TotalProfiles: 1, ReservedMembers: 1}, ErrExternalLimit},
	}
	for _, c := range tests {
		if err := c.capacity.CheckAdmission(Occupancy{}, NoAccess, ExternalAccess); !errors.Is(err, c.want) {
			t.Errorf("capacity %+v: CheckAdmission() = %v, want %v", c.capacity, err, c.want)
		}
	}
}
