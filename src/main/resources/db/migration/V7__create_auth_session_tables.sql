-- ============================================================
-- AVERA - V7
-- Authentication sessions, refresh tokens
-- and staff session selection challenges
-- ============================================================


-- ============================================================
-- 1. STAFF CREDENTIAL VERSION
-- ============================================================

ALTER TABLE auth_password_credentials
    ADD COLUMN credential_version BIGINT NOT NULL DEFAULT 1;

ALTER TABLE auth_password_credentials
    ADD CONSTRAINT chk_password_credential_version
        CHECK (credential_version >= 1);


-- ============================================================
-- 2. AUTHENTICATION SESSIONS
-- ============================================================

CREATE TABLE auth_sessions
(
    id                      UUID PRIMARY KEY,

    identity_id             UUID NOT NULL,

    identity_type           VARCHAR(16) NOT NULL,

    session_slot            SMALLINT NOT NULL,

    status                  VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',

    device_name             VARCHAR(150),

    created_at              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    last_refreshed_at       TIMESTAMPTZ NOT NULL,

    idle_expires_at         TIMESTAMPTZ NOT NULL,

    absolute_expires_at     TIMESTAMPTZ NOT NULL,

    revoked_at              TIMESTAMPTZ,

    revocation_reason       VARCHAR(40),

    updated_at              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,


    CONSTRAINT fk_auth_session_identity
        FOREIGN KEY (identity_id, identity_type)
            REFERENCES auth_identities (id, identity_type)
            ON DELETE RESTRICT,


    CONSTRAINT chk_auth_session_identity_type
        CHECK (identity_type IN ('CUSTOMER', 'STAFF')),


    CONSTRAINT chk_auth_session_slot
        CHECK (
            (identity_type = 'CUSTOMER' AND session_slot = 1)
                OR
            (identity_type = 'STAFF' AND session_slot IN (1, 2))
            ),


    CONSTRAINT chk_auth_session_status
        CHECK (
            status IN (
                       'ACTIVE',
                       'REVOKED',
                       'EXPIRED'
                )
            ),


    CONSTRAINT chk_auth_session_device_name
        CHECK (
            device_name IS NULL
                OR
            BTRIM(device_name) <> ''
            ),


    CONSTRAINT chk_auth_session_timestamps
        CHECK (
            last_refreshed_at >= created_at

                AND idle_expires_at > last_refreshed_at

                AND absolute_expires_at > created_at

                AND idle_expires_at <= absolute_expires_at

                AND updated_at >= last_refreshed_at
            ),


    CONSTRAINT chk_auth_session_revocation
        CHECK (
            (
                status = 'REVOKED'

                    AND revoked_at IS NOT NULL

                    AND revoked_at >= created_at

                    AND revoked_at <= updated_at

                    AND revocation_reason IS NOT NULL
                )
                OR
            (
                status IN ('ACTIVE', 'EXPIRED')

                    AND revoked_at IS NULL

                    AND revocation_reason IS NULL
                )
            ),


    CONSTRAINT chk_auth_session_revocation_reason
        CHECK (
            revocation_reason IS NULL
                OR
            revocation_reason IN (
                                  'LOGOUT',
                                  'LOGOUT_ALL',
                                  'SESSION_REPLACED',
                                  'PASSWORD_RESET',
                                  'PASSWORD_CHANGED',
                                  'IDENTITY_DISABLED',
                                  'REFRESH_TOKEN_REUSE',
                                  'ADMIN_REVOKED',
                                  'DEVICE_TRANSFER',
                                  'SECURITY_EVENT'
                )
            )
);


-- Maximum one active session per identity and slot.

CREATE UNIQUE INDEX uq_auth_sessions_active_slot
    ON auth_sessions (identity_id, session_slot)
    WHERE status = 'ACTIVE';


-- Retrieve session history for an identity.

CREATE INDEX idx_auth_sessions_identity
    ON auth_sessions (identity_id, created_at DESC);


-- Locate expired active sessions efficiently.

CREATE INDEX idx_auth_sessions_idle_expiry
    ON auth_sessions (idle_expires_at)
    WHERE status = 'ACTIVE';


CREATE INDEX idx_auth_sessions_absolute_expiry
    ON auth_sessions (absolute_expires_at)
    WHERE status = 'ACTIVE';


-- ============================================================
-- 3. REFRESH TOKENS
-- ============================================================

CREATE TABLE auth_refresh_tokens
(
    id                      UUID PRIMARY KEY,

    session_id              UUID NOT NULL,

    token_hash              BYTEA NOT NULL,

    status                  VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',

    issued_at               TIMESTAMPTZ NOT NULL,

    expires_at              TIMESTAMPTZ NOT NULL,

    consumed_at             TIMESTAMPTZ,

    replaced_by_token_id    UUID,

    revoked_at              TIMESTAMPTZ,


    CONSTRAINT fk_refresh_token_session
        FOREIGN KEY (session_id)
            REFERENCES auth_sessions (id)
            ON DELETE RESTRICT,


    CONSTRAINT uq_refresh_token_hash
        UNIQUE (token_hash),


    CONSTRAINT uq_refresh_token_id_session
        UNIQUE (id, session_id),


    CONSTRAINT uq_refresh_token_replacement
        UNIQUE (replaced_by_token_id),


    CONSTRAINT fk_refresh_token_replacement
        FOREIGN KEY (replaced_by_token_id, session_id)
            REFERENCES auth_refresh_tokens (id, session_id)
            ON DELETE RESTRICT
            DEFERRABLE INITIALLY DEFERRED,


    CONSTRAINT chk_refresh_token_hash_length
        CHECK (OCTET_LENGTH(token_hash) = 32),


    CONSTRAINT chk_refresh_token_status
        CHECK (
            status IN (
                       'ACTIVE',
                       'CONSUMED',
                       'REVOKED',
                       'EXPIRED'
                )
            ),


    CONSTRAINT chk_refresh_token_expiry
        CHECK (expires_at > issued_at),


    CONSTRAINT chk_refresh_token_not_self_replaced
        CHECK (
            replaced_by_token_id IS NULL
                OR
            replaced_by_token_id <> id
            ),


    CONSTRAINT chk_refresh_token_lifecycle
        CHECK (
            (
                status = 'ACTIVE'

                    AND consumed_at IS NULL

                    AND replaced_by_token_id IS NULL

                    AND revoked_at IS NULL
                )
                OR
            (
                status = 'CONSUMED'

                    AND consumed_at IS NOT NULL

                    AND consumed_at >= issued_at

                    AND consumed_at < expires_at

                    AND replaced_by_token_id IS NOT NULL

                    AND revoked_at IS NULL
                )
                OR
            (
                status = 'REVOKED'

                    AND revoked_at IS NOT NULL

                    AND revoked_at >= issued_at

                    AND consumed_at IS NULL

                    AND replaced_by_token_id IS NULL
                )
                OR
            (
                status = 'EXPIRED'

                    AND consumed_at IS NULL

                    AND replaced_by_token_id IS NULL

                    AND revoked_at IS NULL
                )
            )
);


-- Each session can have only one active refresh token.

CREATE UNIQUE INDEX uq_refresh_tokens_active_session
    ON auth_refresh_tokens (session_id)
    WHERE status = 'ACTIVE';


-- Retrieve refresh token rotation history.

CREATE INDEX idx_refresh_tokens_session
    ON auth_refresh_tokens (session_id, issued_at DESC);


-- Locate expired refresh tokens.

CREATE INDEX idx_refresh_tokens_expiry
    ON auth_refresh_tokens (expires_at)
    WHERE status = 'ACTIVE';


-- ============================================================
-- 4. STAFF SESSION SELECTION CHALLENGES
-- ============================================================

CREATE TABLE auth_session_selection_challenges
(
    id                      UUID PRIMARY KEY,

    identity_id             UUID NOT NULL,

    identity_type           VARCHAR(16) NOT NULL DEFAULT 'STAFF',

    token_hash              BYTEA NOT NULL,

    status                  VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',

    credential_version      BIGINT NOT NULL,

    device_name             VARCHAR(150),

    created_at              TIMESTAMPTZ NOT NULL,

    expires_at              TIMESTAMPTZ NOT NULL,

    consumed_at             TIMESTAMPTZ,

    revoked_at              TIMESTAMPTZ,


    CONSTRAINT fk_session_selection_identity
        FOREIGN KEY (identity_id, identity_type)
            REFERENCES auth_identities (id, identity_type)
            ON DELETE RESTRICT,


    CONSTRAINT fk_session_selection_credential
        FOREIGN KEY (identity_id)
            REFERENCES auth_password_credentials (identity_id)
            ON DELETE RESTRICT,


    CONSTRAINT uq_session_selection_token_hash
        UNIQUE (token_hash),


    CONSTRAINT chk_session_selection_staff_only
        CHECK (identity_type = 'STAFF'),


    CONSTRAINT chk_session_selection_hash_length
        CHECK (OCTET_LENGTH(token_hash) = 32),


    CONSTRAINT chk_session_selection_credential_version
        CHECK (credential_version >= 1),


    CONSTRAINT chk_session_selection_device_name
        CHECK (
            device_name IS NULL
                OR
            BTRIM(device_name) <> ''
            ),


    CONSTRAINT chk_session_selection_status
        CHECK (
            status IN (
                       'ACTIVE',
                       'CONSUMED',
                       'REVOKED',
                       'EXPIRED'
                )
            ),


    CONSTRAINT chk_session_selection_expiry
        CHECK (expires_at > created_at),


    CONSTRAINT chk_session_selection_lifecycle
        CHECK (
            (
                status IN ('ACTIVE', 'EXPIRED')

                    AND consumed_at IS NULL

                    AND revoked_at IS NULL
                )
                OR
            (
                status = 'CONSUMED'

                    AND consumed_at IS NOT NULL

                    AND consumed_at >= created_at

                    AND consumed_at < expires_at

                    AND revoked_at IS NULL
                )
                OR
            (
                status = 'REVOKED'

                    AND revoked_at IS NOT NULL

                    AND revoked_at >= created_at

                    AND consumed_at IS NULL
                )
            )
);


-- Only one outstanding selection challenge per staff identity.

CREATE UNIQUE INDEX uq_session_selection_active_identity
    ON auth_session_selection_challenges (identity_id)
    WHERE status = 'ACTIVE';


CREATE INDEX idx_session_selection_identity
    ON auth_session_selection_challenges (
                                          identity_id,
                                          created_at DESC
        );


CREATE INDEX idx_session_selection_expiry
    ON auth_session_selection_challenges (expires_at)
    WHERE status = 'ACTIVE';


-- ============================================================
-- END OF V7
-- ============================================================