CREATE TABLE auth_identities
(
    id UUID PRIMARY KEY,

    identity_type VARCHAR(16) NOT NULL,

    mobile_number VARCHAR(16),

    email VARCHAR(254),

    mobile_verified_at TIMESTAMPTZ,

    email_verified_at TIMESTAMPTZ,

    status VARCHAR(24) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    updated_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT ck_auth_identity_type
        CHECK (identity_type IN ('CUSTOMER', 'STAFF')),

    CONSTRAINT ck_auth_identity_status
        CHECK (status IN (
                          'PENDING_ACTIVATION',
                          'ACTIVE',
                          'DISABLED'
            )),

    CONSTRAINT uq_auth_identity_type_mobile
        UNIQUE (identity_type, mobile_number),

    CONSTRAINT uq_auth_identity_type_email
        UNIQUE (identity_type, email),

    CONSTRAINT uq_auth_identity_id_type
        UNIQUE (id, identity_type),

    CONSTRAINT ck_auth_identity_mobile_format
        CHECK (
            mobile_number IS NULL
                OR mobile_number ~ '^[+][1-9][0-9]{1,14}$'
),

    CONSTRAINT ck_auth_identity_email_normalized
        CHECK (
            email IS NULL
            OR (
                email = LOWER(BTRIM(email))
                AND email <> ''
            )
        ),

    CONSTRAINT ck_auth_identity_login_identifier
        CHECK (
            (
                identity_type = 'CUSTOMER'
                AND mobile_number IS NOT NULL
                AND mobile_verified_at IS NOT NULL
                AND email IS NULL
            )
            OR
            (
                identity_type = 'STAFF'
                AND (
                    mobile_number IS NOT NULL
                    OR email IS NOT NULL
                )
            )
        ),

    CONSTRAINT ck_auth_identity_mobile_verification
        CHECK (
            mobile_verified_at IS NULL
            OR mobile_number IS NOT NULL
        ),

    CONSTRAINT ck_auth_identity_email_verification
        CHECK (
            email_verified_at IS NULL
            OR email IS NOT NULL
        )
);


CREATE TABLE auth_password_credentials
(
    identity_id UUID PRIMARY KEY,

    identity_type VARCHAR(16) NOT NULL
        DEFAULT 'STAFF',

    password_hash TEXT NOT NULL,

    must_change_password BOOLEAN NOT NULL
        DEFAULT TRUE,

    password_changed_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT ck_auth_password_staff_only
        CHECK (identity_type = 'STAFF'),

    CONSTRAINT ck_auth_password_hash_present
        CHECK (BTRIM(password_hash) <> ''),

    CONSTRAINT fk_auth_password_identity
        FOREIGN KEY (identity_id, identity_type)
            REFERENCES auth_identities(id, identity_type)
            ON DELETE RESTRICT
);