CREATE TABLE auth_roles
(
    id UUID PRIMARY KEY,

    code VARCHAR(64) NOT NULL,

    name VARCHAR(100) NOT NULL,

    description TEXT,

    identity_type VARCHAR(16) NOT NULL,

    role_scope VARCHAR(16) NOT NULL,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL
                               DEFAULT CURRENT_TIMESTAMP,

    updated_at TIMESTAMPTZ NOT NULL
                               DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_auth_role_code
        UNIQUE (code),

    CONSTRAINT uq_auth_role_id_type
        UNIQUE (id, identity_type),

    CONSTRAINT uq_auth_role_id_type_scope
        UNIQUE (id, identity_type, role_scope),

    CONSTRAINT ck_auth_role_type_scope
        CHECK (
            (
                identity_type = 'CUSTOMER'
                    AND role_scope = 'ACCOUNT'
                )
                OR
            (
                identity_type = 'STAFF'
                    AND role_scope IN (
                                       'ORGANIZATION', 'OUTLET'
                    )
                )
            )
);


CREATE TABLE auth_permissions
(
    id UUID PRIMARY KEY,

    code VARCHAR(100) NOT NULL,

    name VARCHAR(100) NOT NULL,

    description TEXT,

    module_code VARCHAR(32) NOT NULL,

    identity_type VARCHAR(16) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_auth_permission_code
        UNIQUE (code),

    CONSTRAINT uq_auth_permission_id_type
        UNIQUE (id, identity_type),

    CONSTRAINT ck_auth_permission_identity_type
        CHECK (
            identity_type IN ('CUSTOMER', 'STAFF')
            )
);


CREATE TABLE auth_identity_roles
(
    identity_id UUID NOT NULL,

    role_id UUID NOT NULL,

    identity_type VARCHAR(16) NOT NULL,

    role_scope VARCHAR(16) NOT NULL,

    assigned_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (identity_id, role_id),

    CONSTRAINT ck_auth_identity_role_scope
        CHECK (
            role_scope IN ('ACCOUNT', 'ORGANIZATION')
            ),

    CONSTRAINT fk_auth_identity_role_identity
        FOREIGN KEY (identity_id, identity_type)
            REFERENCES auth_identities(id, identity_type)
            ON DELETE RESTRICT,

    CONSTRAINT fk_auth_identity_role_role
        FOREIGN KEY (role_id, identity_type, role_scope)
            REFERENCES auth_roles(id, identity_type, role_scope)
            ON DELETE RESTRICT
);


CREATE TABLE auth_role_permissions
(
    role_id UUID NOT NULL,

    permission_id UUID NOT NULL,

    identity_type VARCHAR(16) NOT NULL,

    assigned_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (role_id, permission_id),

    CONSTRAINT fk_auth_role_permission_role
        FOREIGN KEY (role_id, identity_type)
            REFERENCES auth_roles(id, identity_type)
            ON DELETE RESTRICT,

    CONSTRAINT fk_auth_role_permission_permission
        FOREIGN KEY (permission_id, identity_type)
            REFERENCES auth_permissions(id, identity_type)
            ON DELETE RESTRICT
);


CREATE INDEX idx_auth_identity_roles_role
    ON auth_identity_roles(role_id);

CREATE INDEX idx_auth_role_permissions_permission
    ON auth_role_permissions(permission_id);