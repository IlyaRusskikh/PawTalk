package main

func pinRelayDenyBootstrapSource(dataDir, _ string) (func(), error) {
	lease, err := acquireRelayPayloadLease(dataDir)
	if err != nil {
		return nil, err
	}
	return func() { _ = lease.close() }, nil
}

func pinRelayMigrationCommitSource(dataDir, path string) (func(), error) {
	return pinRelayDenyBootstrapSource(dataDir, path)
}
