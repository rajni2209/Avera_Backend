INSERT INTO auth_roles
(
    id,
    code,
    name,
    identity_type,
    role_scope
)
VALUES
    (gen_random_uuid(), 'CUSTOMER',
     'Customer', 'CUSTOMER', 'ACCOUNT'),

    (gen_random_uuid(), 'SUPER_ADMIN',
     'Super Administrator', 'STAFF', 'ORGANIZATION'),

    (gen_random_uuid(), 'ADMIN',
     'Administrator', 'STAFF', 'ORGANIZATION'),

    (gen_random_uuid(), 'OUTLET_MANAGER',
     'Outlet Manager', 'STAFF', 'OUTLET'),

    (gen_random_uuid(), 'CASHIER',
     'Cashier', 'STAFF', 'OUTLET'),

    (gen_random_uuid(), 'BARISTA',
     'Barista', 'STAFF', 'OUTLET'),

    (gen_random_uuid(), 'SUPPORT_EXECUTIVE',
     'Support Executive', 'STAFF', 'ORGANIZATION'),

    (gen_random_uuid(), 'FINANCE_EXECUTIVE',
     'Finance Executive', 'STAFF', 'ORGANIZATION'),

    (gen_random_uuid(), 'MARKETING_EXECUTIVE',
     'Marketing Executive', 'STAFF', 'ORGANIZATION');


INSERT INTO auth_permissions
(
    id,
    code,
    name,
    module_code,
    identity_type
)
VALUES
    (
        gen_random_uuid(),
        'CUSTOMER_PROFILE_READ_SELF',
        'Read Own Customer Profile',
        'BE-02',
        'CUSTOMER'
    ),
    (
        gen_random_uuid(),
        'CUSTOMER_PROFILE_UPDATE_SELF',
        'Update Own Customer Profile',
        'BE-02',
        'CUSTOMER'
    ),
    (
        gen_random_uuid(),
        'STAFF_CREATE',
        'Create Staff Account',
        'BE-01',
        'STAFF'
    ),
    (
        gen_random_uuid(),
        'STAFF_RESET_PASSWORD',
        'Reset Staff Password',
        'BE-01',
        'STAFF'
    );


INSERT INTO auth_role_permissions
(
    role_id,
    permission_id,
    identity_type
)
SELECT r.id, p.id, r.identity_type
FROM auth_roles r
         JOIN auth_permissions p
              ON r.identity_type = p.identity_type
WHERE
    (
        r.code = 'CUSTOMER'
            AND p.code IN (
                           'CUSTOMER_PROFILE_READ_SELF',
                           'CUSTOMER_PROFILE_UPDATE_SELF'
            )
        )
   OR
    (
        r.code IN ('SUPER_ADMIN', 'OUTLET_MANAGER')
            AND p.code IN (
                           'STAFF_CREATE',
                           'STAFF_RESET_PASSWORD'
            )
        );