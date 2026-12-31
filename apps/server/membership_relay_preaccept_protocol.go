package main

// The v5 Host projection extends v4 with decision heads while retaining the
// exact pre-accept transport contract. Older projections cannot authorize it.
func relayPreacceptAuthorityProtocol(protocol int) bool {
	return protocol == 4 || protocol == 5 || protocol == 6
}
