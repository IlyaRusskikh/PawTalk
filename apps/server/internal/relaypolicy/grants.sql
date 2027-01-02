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
    FOREIGN KEY (membership_incarnation,profile_id)
        REFERENCES relay_community_memberships(incarnation,relay_profile_id) DEFERRABLE INITIALLY DEFERRED,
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

CREATE TABLE IF NOT EXISTS relay_community_memberships (
    incarnation TEXT PRIMARY KEY NOT NULL,
    community_api INTEGER NOT NULL CHECK (community_api IN (2, 3)),
    community_profile_id TEXT NOT NULL,
    relay_profile_id TEXT NOT NULL,
    ended_at_ms INTEGER CHECK (ended_at_ms > 0),
    UNIQUE (incarnation,relay_profile_id)
) STRICT;
CREATE INDEX IF NOT EXISTS relay_community_memberships_profile
    ON relay_community_memberships (community_api, community_profile_id) WHERE ended_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS relay_admission_grants_live_profile ON relay_admission_grants (profile_id, expires_at_ms)
    WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS relay_admission_grants_live_issuer ON relay_admission_grants (issuer_profile_id, expires_at_ms)
    WHERE revoked_at_ms IS NULL AND issuer_profile_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS relay_friend_codes (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    code_id TEXT NOT NULL,
    code_digest BLOB NOT NULL UNIQUE CHECK (length(code_digest) = 32),
    recipient_id TEXT NOT NULL,
    issuer_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
    use_limit INTEGER NOT NULL CHECK (use_limit > 0),
    revoked_at_ms INTEGER CHECK (revoked_at_ms >= issued_at_ms),
    PRIMARY KEY (relay_id, generation_id, code_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_friend_code_uses (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    code_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, code_id)
        REFERENCES relay_friend_codes(relay_id, generation_id, code_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_friend_code_uses_code
    ON relay_friend_code_uses (relay_id, generation_id, code_id);

CREATE TABLE IF NOT EXISTS relay_friend_request_reservations (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    ciphertext_bytes INTEGER NOT NULL CHECK (ciphertext_bytes > 0),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, requester_id, request_id)
        REFERENCES relay_friend_code_uses(relay_id, generation_id, requester_id, request_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_friend_request_recipient
    ON relay_friend_request_reservations(relay_id, generation_id, recipient_id, requester_id, request_id);

CREATE TABLE IF NOT EXISTS relay_friend_request_addresses (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL CHECK (length(recipient_device_id) = 64),
    requester_device_id TEXT NOT NULL CHECK (length(requester_device_id) = 64),
    requester_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    sender_signal_proof TEXT NOT NULL CHECK (length(CAST(sender_signal_proof AS BLOB)) BETWEEN 2 AND 1024
        AND json_valid(sender_signal_proof) AND json_type(sender_signal_proof) = 'object'),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, requester_id, request_id)
        REFERENCES relay_friend_request_reservations(relay_id, generation_id, requester_id, request_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_friend_request_device_recipient
    ON relay_friend_request_addresses(relay_id, generation_id, recipient_id, recipient_device_id, requester_id, request_id);

CREATE TABLE IF NOT EXISTS relay_friend_request_sender_rosters (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    sender_roster TEXT NOT NULL CHECK (length(CAST(sender_roster AS BLOB)) BETWEEN 2 AND 8192
        AND json_valid(sender_roster) AND json_type(sender_roster) = 'object'),
    verified_at_ms INTEGER NOT NULL CHECK (verified_at_ms > 0),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, requester_id, request_id)
        REFERENCES relay_friend_request_addresses(relay_id, generation_id, requester_id, request_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_friend_request_publications (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    broker_sequence INTEGER NOT NULL CHECK (broker_sequence > 0),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, requester_id, request_id)
        REFERENCES relay_friend_request_reservations(relay_id, generation_id, requester_id, request_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_friend_request_settlements (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    acknowledged INTEGER NOT NULL CHECK (acknowledged IN (0, 1)),
    released INTEGER NOT NULL CHECK (released IN (0, 1)),
    CHECK (acknowledged = 1 OR released = 1),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, requester_id, request_id)
        REFERENCES relay_friend_request_addresses(relay_id, generation_id, requester_id, request_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_friend_resolutions (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    ciphertext_bytes INTEGER NOT NULL CHECK (ciphertext_bytes > 0),
    ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    broker_sequence INTEGER NOT NULL DEFAULT 0 CHECK (broker_sequence >= 0),
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    released INTEGER NOT NULL DEFAULT 0 CHECK (released IN (0, 1)),
    CHECK (acknowledged = 0 OR broker_sequence > 0),
    PRIMARY KEY (relay_id, generation_id, requester_id, request_id),
    FOREIGN KEY (relay_id, generation_id, requester_id, request_id)
        REFERENCES relay_friend_request_addresses(relay_id, generation_id, requester_id, request_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_friend_resolution_cleanup
    ON relay_friend_resolutions(relay_id, generation_id, acknowledged, expires_at_ms)
    WHERE released = 0;

CREATE TABLE IF NOT EXISTS relay_first_contact_broker_budget (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    max_envelope_bytes INTEGER NOT NULL CHECK (max_envelope_bytes > 0),
    max_reserved_bytes INTEGER NOT NULL CHECK (max_reserved_bytes >= max_envelope_bytes),
    max_reservations INTEGER NOT NULL CHECK (max_reservations > 0),
    max_retained_reservations INTEGER NOT NULL CHECK (max_retained_reservations >= 0),
    resolutions INTEGER NOT NULL CHECK (resolutions IN (0, 1)),
    PRIMARY KEY (relay_id, generation_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_session_rosters (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    proof TEXT NOT NULL CHECK (length(proof) <= 8192),
    before_authority TEXT NOT NULL,
    quarantined INTEGER NOT NULL CHECK (quarantined IN (0, 1)),
    PRIMARY KEY (relay_id, generation_id, profile_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_session_roster_history (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    proof TEXT NOT NULL CHECK (length(CAST(proof AS BLOB)) BETWEEN 2 AND 8192
        AND json_valid(proof) AND json_type(proof) = 'object'),
    PRIMARY KEY (relay_id, generation_id, profile_id, revision),
    FOREIGN KEY (relay_id, generation_id, profile_id)
        REFERENCES relay_session_rosters(relay_id, generation_id, profile_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_server_authority (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    operation TEXT NOT NULL,
    digest TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS relay_signal_identities (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL CHECK (length(profile_id) = 64),
    device_id TEXT NOT NULL CHECK (length(device_id) = 64),
    roster_head TEXT NOT NULL CHECK (length(roster_head) = 64),
    signal_public_key TEXT NOT NULL CHECK (length(signal_public_key) = 44),
    signature TEXT NOT NULL CHECK (length(signature) = 86),
    PRIMARY KEY (relay_id, generation_id, profile_id, device_id),
    FOREIGN KEY (relay_id, generation_id, profile_id)
        REFERENCES relay_session_rosters(relay_id, generation_id, profile_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_read_receipt_capabilities (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL CHECK (length(profile_id) = 64),
    device_id TEXT NOT NULL CHECK (length(device_id) = 64),
    roster_head TEXT NOT NULL CHECK (length(roster_head) = 64),
    issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
    proof TEXT NOT NULL CHECK (length(CAST(proof AS BLOB)) BETWEEN 2 AND 1024 AND json_valid(proof)),
    PRIMARY KEY (relay_id, generation_id, profile_id, device_id),
    FOREIGN KEY (relay_id, generation_id, profile_id)
        REFERENCES relay_session_rosters(relay_id, generation_id, profile_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_signal_prekey_publications (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL CHECK (length(profile_id) = 64),
    device_id TEXT NOT NULL CHECK (length(device_id) = 64),
    roster_head TEXT NOT NULL CHECK (length(roster_head) = 64),
    grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    ec_prekey_id INTEGER NOT NULL CHECK (ec_prekey_id BETWEEN 0 AND 4294967295),
    pq_prekey_id INTEGER NOT NULL CHECK (pq_prekey_id BETWEEN 0 AND 4294967295),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    proof TEXT NOT NULL CHECK (length(CAST(proof AS BLOB)) BETWEEN 2 AND 4096 AND json_valid(proof)),
    PRIMARY KEY (relay_id, generation_id, profile_id, device_id, ec_prekey_id),
    UNIQUE (relay_id, generation_id, profile_id, device_id, pq_prekey_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_signal_prekey_claims (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    code_id TEXT NOT NULL,
    requester_id TEXT NOT NULL CHECK (length(requester_id) = 64),
    requester_device_id TEXT NOT NULL CHECK (length(requester_device_id) = 64),
    requester_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    request_id TEXT NOT NULL CHECK (length(request_id) = 64),
    recipient_id TEXT NOT NULL CHECK (length(recipient_id) = 64 AND requester_id <> recipient_id),
    recipient_device_id TEXT NOT NULL CHECK (length(recipient_device_id) = 64),
    ec_prekey_id INTEGER NOT NULL,
    PRIMARY KEY (relay_id, generation_id, code_id, recipient_device_id),
    UNIQUE (relay_id, generation_id, recipient_id, recipient_device_id, ec_prekey_id),
    UNIQUE (relay_id, generation_id, requester_id, request_id, recipient_device_id),
    FOREIGN KEY (relay_id, generation_id, code_id)
        REFERENCES relay_friend_codes(relay_id, generation_id, code_id),
    FOREIGN KEY (relay_id, generation_id, recipient_id, recipient_device_id, ec_prekey_id)
        REFERENCES relay_signal_prekey_publications(relay_id, generation_id, profile_id, device_id, ec_prekey_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_consent_signal_prekey_claims (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    consent_digest TEXT NOT NULL CHECK (length(consent_digest) = 64),
    attempt_id TEXT NOT NULL CHECK (length(attempt_id) = 64),
    requester_id TEXT NOT NULL CHECK (length(requester_id) = 64),
    requester_device_id TEXT NOT NULL CHECK (length(requester_device_id) = 64),
    requester_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    requester_roster_head TEXT NOT NULL CHECK (length(requester_roster_head) = 64),
    recipient_id TEXT NOT NULL CHECK (length(recipient_id) = 64 AND requester_id <> recipient_id),
    recipient_device_id TEXT NOT NULL CHECK (length(recipient_device_id) = 64),
    ec_prekey_id INTEGER NOT NULL,
    PRIMARY KEY (relay_id, generation_id, consent_digest),
    UNIQUE (relay_id, generation_id, requester_id, requester_device_id, attempt_id),
    UNIQUE (relay_id, generation_id, recipient_id, recipient_device_id, ec_prekey_id),
    FOREIGN KEY (relay_id, generation_id, recipient_id, recipient_device_id, ec_prekey_id)
        REFERENCES relay_signal_prekey_publications(relay_id, generation_id, profile_id, device_id, ec_prekey_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_own_device_signal_prekey_claims (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    consent_digest TEXT NOT NULL CHECK (length(consent_digest) = 64),
    attempt_id TEXT NOT NULL CHECK (length(attempt_id) = 64),
    requester_id TEXT NOT NULL CHECK (length(requester_id) = 64),
    requester_device_id TEXT NOT NULL CHECK (length(requester_device_id) = 64),
    requester_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    requester_roster_head TEXT NOT NULL CHECK (length(requester_roster_head) = 64),
    recipient_id TEXT NOT NULL CHECK (length(recipient_id) = 64 AND requester_id = recipient_id),
    recipient_device_id TEXT NOT NULL CHECK (length(recipient_device_id) = 64 AND requester_device_id <> recipient_device_id),
    ec_prekey_id INTEGER NOT NULL,
    PRIMARY KEY (relay_id, generation_id, consent_digest),
    UNIQUE (relay_id, generation_id, requester_id, requester_device_id, attempt_id),
    UNIQUE (relay_id, generation_id, recipient_id, recipient_device_id, ec_prekey_id),
    FOREIGN KEY (relay_id, generation_id, recipient_id, recipient_device_id, ec_prekey_id)
        REFERENCES relay_signal_prekey_publications(relay_id, generation_id, profile_id, device_id, ec_prekey_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_consent_signal_receipts (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    consent_digest TEXT NOT NULL CHECK (length(consent_digest) = 64),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 2 AND 1024),
    PRIMARY KEY (relay_id, generation_id, consent_digest),
    FOREIGN KEY (relay_id, generation_id, consent_digest)
        REFERENCES relay_consent_signal_prekey_claims(relay_id, generation_id, consent_digest)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_direct_route_permissions (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL,
    sender_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    recipient_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    revision INTEGER NOT NULL CHECK (revision > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, recipient_id, recipient_device_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_direct_route_permissions_recipient
    ON relay_direct_route_permissions(relay_id, generation_id, recipient_id, recipient_device_id);

CREATE TABLE IF NOT EXISTS relay_own_device_permissions (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL CHECK (sender_device_id <> recipient_device_id),
    roster_head TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    revision INTEGER NOT NULL CHECK (revision > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
    PRIMARY KEY (relay_id, generation_id, profile_id, sender_device_id, recipient_device_id)
) STRICT;

-- Independent transport purpose. The legacy row above remains the authority
-- for shared-unpin; neither purpose can overwrite the other direction.
CREATE TABLE IF NOT EXISTS relay_own_device_content_permissions (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL CHECK (sender_device_id <> recipient_device_id),
    roster_head TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    revision INTEGER NOT NULL CHECK (revision > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
    approval_digest TEXT NOT NULL,
    issue_operation TEXT NOT NULL,
    revoke_operation TEXT NOT NULL,
    PRIMARY KEY (relay_id, generation_id, profile_id, sender_device_id, recipient_device_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL,
    sender_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    recipient_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    ciphertext_bytes INTEGER NOT NULL CHECK (ciphertext_bytes > 0),
    ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    broker_sequence INTEGER CHECK (broker_sequence > 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_attachments (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    object_id BLOB NOT NULL CHECK (length(object_id) = 32),
    request_id BLOB NOT NULL CHECK (length(request_id) = 32),
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL,
    sender_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    recipient_grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
    route_revision INTEGER NOT NULL CHECK (route_revision > 0),
    ciphertext_bytes INTEGER NOT NULL CHECK (ciphertext_bytes > 0),
    ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    state INTEGER NOT NULL CHECK (state IN (1, 2, 3, 4)),
    PRIMARY KEY (relay_id, generation_id, object_id),
    UNIQUE (relay_id, generation_id, sender_id, sender_device_id, request_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_attachments_expiry ON relay_attachments
    (relay_id, generation_id, expires_at_ms, object_id) WHERE state != 4;

CREATE TABLE IF NOT EXISTS relay_attachment_upload_progress (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    object_id BLOB NOT NULL CHECK (length(object_id) = 32),
    committed_bytes INTEGER NOT NULL CHECK (committed_bytes > 0),
    PRIMARY KEY (relay_id, generation_id, object_id),
    FOREIGN KEY (relay_id, generation_id, object_id)
        REFERENCES relay_attachments(relay_id, generation_id, object_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_attachments (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    route_revision INTEGER NOT NULL CHECK (route_revision > 0),
    object_ids BLOB NOT NULL CHECK (length(object_ids) BETWEEN 32 AND 1024 AND length(object_ids) % 32 = 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id),
    FOREIGN KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
        REFERENCES relay_device_mailbox(relay_id, generation_id, sender_id, sender_device_id, envelope_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_route_revision (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    route_revision INTEGER NOT NULL CHECK (route_revision > 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id),
    FOREIGN KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
        REFERENCES relay_device_mailbox(relay_id, generation_id, sender_id, sender_device_id, envelope_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_ack (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id),
    FOREIGN KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
        REFERENCES relay_device_mailbox(relay_id, generation_id, sender_id, sender_device_id, envelope_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_released (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id),
    FOREIGN KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
        REFERENCES relay_device_mailbox(relay_id, generation_id, sender_id, sender_device_id, envelope_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_device_mailbox_expiry
    ON relay_device_mailbox(relay_id, generation_id, expires_at_ms);

CREATE INDEX IF NOT EXISTS relay_device_mailbox_inbox
    ON relay_device_mailbox(relay_id, generation_id, recipient_id, recipient_device_id,
        recipient_grant_id, sender_id, sender_device_id, envelope_id);

CREATE TABLE IF NOT EXISTS relay_device_mailbox_broker_budget (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    stream_id TEXT NOT NULL UNIQUE,
    max_records INTEGER NOT NULL CHECK (max_records > 0),
    max_bytes INTEGER NOT NULL CHECK (max_bytes > 0),
    payload_overhead_bytes INTEGER NOT NULL CHECK (payload_overhead_bytes > 0 AND payload_overhead_bytes < max_bytes),
    marker_bytes INTEGER NOT NULL CHECK (marker_bytes > 0 AND marker_bytes <= max_bytes),
    PRIMARY KEY (relay_id, generation_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_broker_slots (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    charged_bytes INTEGER NOT NULL CHECK (charged_bytes > 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id),
    FOREIGN KEY (relay_id, generation_id) REFERENCES relay_device_mailbox_broker_budget(relay_id, generation_id)
) STRICT;

-- The second physical stream has its own Host-approved reservation ledger.
-- Existing v1 rows and their exact replay identities stay in the original tables.
CREATE TABLE IF NOT EXISTS relay_device_mailbox_broker_budget_v2 (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    stream_id TEXT NOT NULL UNIQUE,
    max_records INTEGER NOT NULL CHECK (max_records > 0),
    max_bytes INTEGER NOT NULL CHECK (max_bytes > 0),
    payload_overhead_bytes INTEGER NOT NULL CHECK (payload_overhead_bytes > 0 AND payload_overhead_bytes < max_bytes),
    marker_bytes INTEGER NOT NULL CHECK (marker_bytes > 0 AND marker_bytes <= max_bytes),
    host_decision_digest TEXT NOT NULL CHECK (length(host_decision_digest) = 64),
    PRIMARY KEY (relay_id, generation_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_broker_slots_v2 (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    charged_bytes INTEGER NOT NULL CHECK (charged_bytes > 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id),
    FOREIGN KEY (relay_id, generation_id) REFERENCES relay_device_mailbox_broker_budget_v2(relay_id, generation_id)
) STRICT;

-- v2 IDs use one opaque wire shape for all application events. After a
-- terminal broker record is physically retired, exact IDs remain blocked by
-- these compact entries until the maximum possible client replay horizon.
CREATE TABLE IF NOT EXISTS relay_device_mailbox_v2_replay_floor (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    issued_floor_ms INTEGER NOT NULL CHECK (issued_floor_ms >= 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id)
) STRICT;

CREATE TABLE IF NOT EXISTS relay_device_mailbox_v2_retired (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms > 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
) STRICT;

-- PREPARED survives the gap between a durable SQL decision and deleting the
-- exact terminal marker in the independent v2 JetStream store.
CREATE TABLE IF NOT EXISTS relay_device_mailbox_v2_retire_intent (
    relay_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    ciphertext_bytes INTEGER NOT NULL CHECK (ciphertext_bytes > 0),
    ciphertext_digest BLOB NOT NULL CHECK (length(ciphertext_digest) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    broker_sequence INTEGER NOT NULL CHECK (broker_sequence >= 0),
    PRIMARY KEY (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
) STRICT;

CREATE INDEX IF NOT EXISTS relay_device_mailbox_v2_retired_issued
    ON relay_device_mailbox_v2_retired(relay_id, generation_id, sender_id, sender_device_id, issued_at_ms);

CREATE INDEX IF NOT EXISTS relay_device_mailbox_v2_retired_sweep
    ON relay_device_mailbox_v2_retired(relay_id, generation_id, issued_at_ms, sender_id, sender_device_id);
