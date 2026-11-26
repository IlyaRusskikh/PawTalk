CREATE TABLE IF NOT EXISTS relay_membership_revocations (
    incarnation TEXT PRIMARY KEY NOT NULL,
    revoked_at_ms INTEGER NOT NULL CHECK (revoked_at_ms > 0)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_admission_grants (
    grant_id TEXT PRIMARY KEY NOT NULL,
    profile_id TEXT NOT NULL,
    source INTEGER NOT NULL,
    membership_incarnation TEXT,
    parent_grant_id TEXT REFERENCES relay_admission_grants(grant_id),
    issuer_profile_id TEXT,
    issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
    delegation_depth INTEGER NOT NULL CHECK (delegation_depth >= 0),
    revoked_at_ms INTEGER CHECK (revoked_at_ms > 0),
    CHECK (
        (source = 1 AND membership_incarnation IS NULL AND parent_grant_id IS NULL AND issuer_profile_id IS NULL)
        OR
        (source = 2 AND membership_incarnation IS NOT NULL AND parent_grant_id IS NULL AND issuer_profile_id IS NULL)
        OR
        (source = 3 AND membership_incarnation IS NULL AND parent_grant_id IS NOT NULL AND issuer_profile_id IS NOT NULL)
    )
) STRICT;

CREATE INDEX IF NOT EXISTS relay_admission_grants_parent ON relay_admission_grants (parent_grant_id);
CREATE INDEX IF NOT EXISTS relay_admission_grants_membership ON relay_admission_grants (membership_incarnation)
    WHERE membership_incarnation IS NOT NULL;
CREATE INDEX IF NOT EXISTS relay_admission_grants_root_expiry ON relay_admission_grants (expires_at_ms)
    WHERE parent_grant_id IS NULL AND revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS relay_admission_grants_live_profile ON relay_admission_grants (profile_id, expires_at_ms)
    WHERE revoked_at_ms IS NULL;
