CREATE TABLE customer_profiles
(
    id UUID PRIMARY KEY,

    identity_id UUID NOT NULL,

    identity_type VARCHAR(16) NOT NULL
        DEFAULT 'CUSTOMER',

    display_name VARCHAR(150),

    contact_email VARCHAR(254),

    date_of_birth DATE,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    updated_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_customer_profile_identity
        UNIQUE (identity_id),

    CONSTRAINT ck_customer_profile_identity_type
        CHECK (identity_type = 'CUSTOMER'),

    CONSTRAINT fk_customer_profile_identity
        FOREIGN KEY (identity_id, identity_type)
            REFERENCES auth_identities(id, identity_type)
            ON DELETE RESTRICT,

    CONSTRAINT ck_customer_profile_display_name
        CHECK (
            display_name IS NULL
                OR BTRIM(display_name) <> ''
            )
);