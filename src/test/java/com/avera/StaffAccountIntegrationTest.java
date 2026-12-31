package com.avera;

import com.avera.auth.api.IdentityStatus;

import com.avera.auth.internal.dto.StaffAccountRequest;
import com.avera.auth.internal.dto.StaffAccountResult;

import com.avera.auth.internal.password.StaffPasswordService;
import com.avera.auth.internal.service.StaffAccountService;
import com.avera.auth.internal.dto.StaffProvisioningResult;
import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.auth.internal.dto.StaffLoginRequest;
import com.avera.auth.internal.service.StaffAuthenticationService;

import com.avera.common.api.AveraException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
class StaffAccountIntegrationTest {

    private static final String CREATOR_EMAIL =
            "staff-provisioning-admin@example.test";

    private static final String STAFF_EMAIL =
            "new.staff@example.test";

    private static final String STAFF_MOBILE =
            "+12025550190";

    @Autowired
    private StaffAuthenticationService authenticationService;

    @Autowired
    private StaffAccountService staffAccountService;

    @Autowired
    private StaffPasswordService passwordService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PlatformTransactionManager transactionManager;


    private UUID creatorId;

    private boolean testDatabaseConfirmed;


    @BeforeEach
    void setUp() {

        String database = jdbcTemplate.queryForObject(

                "SELECT current_database()",

                String.class
        );

        assertEquals("avera_test", database);

        testDatabaseConfirmed = true;

        cleanup();

        creatorId = createAuthorizedAdministrator();
    }


    // TEST 1: Staff creation with mobile and email

    @Test
    void createsStaffAccountSuccessfully() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );

        StaffAccountResult result =
                provisioning.account();

        String temporaryPassword =
                provisioning.temporaryPassword();


        assertNotNull(result.identityId());

        assertNotNull(temporaryPassword);

        assertEquals(
                15,
                temporaryPassword.length()
        );

        assertEquals(
                IdentityStatus.PENDING_ACTIVATION,
                result.status()
        );

        assertEquals(
                "ADMIN",
                result.roleCode()
        );

        assertTrue(
                result.mustChangePassword()
        );


        String storedHash =
                jdbcTemplate.queryForObject("""
                    SELECT password_hash
                    FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,

                        String.class,

                        result.identityId()
                );


        assertNotNull(storedHash);

        assertNotEquals(
                temporaryPassword,
                storedHash
        );

        assertTrue(
                storedHash.startsWith(
                        "{argon2id-v1}$argon2id$"
                )
        );

        assertTrue(
                passwordService.matches(

                        temporaryPassword,

                        storedHash
                )
        );


        Boolean mustChangePassword =
                jdbcTemplate.queryForObject("""
                    SELECT must_change_password
                    FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,

                        Boolean.class,

                        result.identityId()
                );

        assertEquals(
                true,
                mustChangePassword
        );


        String identityType =
                jdbcTemplate.queryForObject("""
                    SELECT identity_type
                    FROM auth_identities
                    WHERE id = ?
                    """,

                        String.class,

                        result.identityId()
                );

        assertEquals(
                "STAFF",
                identityType
        );


        String email =
                jdbcTemplate.queryForObject("""
                    SELECT email
                    FROM auth_identities
                    WHERE id = ?
                    """,

                        String.class,

                        result.identityId()
                );

        assertEquals(
                STAFF_EMAIL,
                email
        );


        String mobile =
                jdbcTemplate.queryForObject("""
                    SELECT mobile_number
                    FROM auth_identities
                    WHERE id = ?
                    """,

                        String.class,

                        result.identityId()
                );

        assertEquals(
                STAFF_MOBILE,
                mobile
        );


        String assignedRole =
                jdbcTemplate.queryForObject("""
                    SELECT r.code
                    FROM auth_identity_roles ir
                    JOIN auth_roles r
                        ON r.id = ir.role_id
                    WHERE ir.identity_id = ?
                    """,

                        String.class,

                        result.identityId()
                );

        assertEquals(
                "ADMIN",
                assignedRole
        );

        assertEquals(
                1,
                countStaffAccounts()
        );
    }


    // TEST 2: Email-only staff account

    @Test
    void createsStaffUsingOnlyEmail() {

        StaffAccountResult result = createStaff(

                null,

                STAFF_EMAIL,

                "ADMIN"
        );

        assertNotNull(result.identityId());

        String mobile = jdbcTemplate.queryForObject("""
                SELECT mobile_number
                FROM auth_identities
                WHERE id = ?
                """,

                String.class,

                result.identityId()
        );

        assertNull(mobile);

        assertEquals(1, countStaffAccounts());
    }


    // TEST 3: Mobile-only staff account

    @Test
    void createsStaffUsingOnlyMobile() {

        StaffAccountResult result = createStaff(

                STAFF_MOBILE,

                null,

                "ADMIN"
        );

        assertNotNull(result.identityId());

        String email = jdbcTemplate.queryForObject("""
                SELECT email
                FROM auth_identities
                WHERE id = ?
                """,

                String.class,

                result.identityId()
        );

        assertNull(email);

        assertEquals(1, countStaffAccounts());
    }


    // TEST 4: Missing login identifiers

    @Test
    void rejectsMissingMobileAndEmail() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(
                        null,
                        null,
                        "ADMIN"
                )
        );

        assertEquals(
                "STAFF_LOGIN_IDENTIFIER_REQUIRED",
                exception.getCode()
        );

        assertEquals(0, countStaffAccounts());
    }


    // TEST 5: Duplicate normalized email

    @Test
    void rejectsDuplicateStaffEmail() {

        createStaff(
                null,
                STAFF_EMAIL,
                "ADMIN"
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(

                        null,

                        "NEW.STAFF@EXAMPLE.TEST",

                        "ADMIN"
                )
        );

        assertEquals(
                "STAFF_ACCOUNT_ALREADY_EXISTS",
                exception.getCode()
        );

        assertEquals(
                AveraException.Kind.CONFLICT,
                exception.getKind()
        );

        assertEquals(1, countStaffAccounts());
    }


    // TEST 6: Duplicate normalized mobile

    @Test
    void rejectsDuplicateStaffMobile() {

        createStaff(
                STAFF_MOBILE,
                null,
                "ADMIN"
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(

                        "+1 202-555-0190",

                        null,

                        "ADMIN"
                )
        );

        assertEquals(
                "STAFF_ACCOUNT_ALREADY_EXISTS",
                exception.getCode()
        );

        assertEquals(1, countStaffAccounts());
    }


    // TEST 7: Unknown creator

    @Test
    void rejectsUnauthorizedCreator() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> staffAccountService.createStaff(

                        UUID.randomUUID(),

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                )
        );

        assertEquals(

                "STAFF_CREATION_FORBIDDEN",

                exception.getCode()
        );

        assertEquals(

                AveraException.Kind.FORBIDDEN,

                exception.getKind()
        );

        assertEquals(
                0,
                countStaffAccounts()
        );
    }


    // TEST 8: Disabled administrator

    @Test
    void rejectsDisabledAdministrator() {

        jdbcTemplate.update("""
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE id = ?
                """,

                creatorId
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(

                        STAFF_MOBILE,

                        STAFF_EMAIL,

                        "ADMIN"
                )
        );

        assertEquals(
                "STAFF_CREATION_FORBIDDEN",
                exception.getCode()
        );

        assertEquals(0, countStaffAccounts());
    }


    // TEST 9: Administrator requires password change

    @Test
    void rejectsAdministratorWithTemporaryPassword() {

        jdbcTemplate.update("""
                UPDATE auth_password_credentials
                SET must_change_password = TRUE
                WHERE identity_id = ?
                """,

                creatorId
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(

                        STAFF_MOBILE,

                        STAFF_EMAIL,

                        "ADMIN"
                )
        );

        assertEquals(
                "STAFF_CREATION_FORBIDDEN",
                exception.getCode()
        );

        assertEquals(0, countStaffAccounts());
    }


    // TEST 10: Prevent SUPER_ADMIN provisioning

    @Test
    void rejectsSuperAdminRoleAssignment() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(

                        STAFF_MOBILE,

                        STAFF_EMAIL,

                        "SUPER_ADMIN"
                )
        );

        assertEquals(
                "STAFF_ROLE_NOT_ASSIGNABLE",
                exception.getCode()
        );

        assertEquals(0, countStaffAccounts());
    }


    // TEST 11: Prevent global outlet-role assignment

    @Test
    void rejectsOutletScopedRoleAssignment() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> createStaff(

                        STAFF_MOBILE,

                        STAFF_EMAIL,

                        "CASHIER"
                )
        );

        assertEquals(
                "STAFF_ROLE_NOT_ASSIGNABLE",
                exception.getCode()
        );

        assertEquals(0, countStaffAccounts());
    }


    // TEST 12: Reject invalid temporary password

    @Test
    void doesNotExposeTemporaryPasswordInToString() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );


        String output = provisioning.toString();


        assertFalse(
                output.contains(
                        provisioning.temporaryPassword()
                )
        );


        assertTrue(
                output.contains(
                        "temporaryPassword=REDACTED"
                )
        );
    }


    // TEST 13: Rollback all account records together

    @Test
    void rollsBackStaffAccountAndCredentialsTogether() {

        TransactionTemplate transactionTemplate =
                new TransactionTemplate(
                        transactionManager
                );

        UUID[] createdIdentityId = new UUID[1];


        assertThrows(

                IllegalStateException.class,

                () -> transactionTemplate.execute(status -> {

                    StaffAccountResult result = createStaff(

                            STAFF_MOBILE,

                            STAFF_EMAIL,

                            "ADMIN"
                    );

                    createdIdentityId[0] =
                            result.identityId();

                    assertEquals(1, countStaffAccounts());

                    throw new IllegalStateException(
                            "SIMULATED_TRANSACTION_FAILURE"
                    );
                })
        );


        assertNotNull(createdIdentityId[0]);

        assertEquals(0, countStaffAccounts());


        Integer credentialCount =
                jdbcTemplate.queryForObject("""
                        SELECT COUNT(*)
                        FROM auth_password_credentials
                        WHERE identity_id = ?
                        """,

                        Integer.class,

                        createdIdentityId[0]
                );

        assertEquals(0, credentialCount);


        Integer roleCount =
                jdbcTemplate.queryForObject("""
                        SELECT COUNT(*)
                        FROM auth_identity_roles
                        WHERE identity_id = ?
                        """,

                        Integer.class,

                        createdIdentityId[0]
                );

        assertEquals(0, roleCount);
    }


    // --------------------------------------------------
    // Staff account helper
    // --------------------------------------------------

    private StaffAccountResult createStaff(

            String mobile,

            String email,

            String roleCode
    ) {

        return staffAccountService.createStaff(

                creatorId,

                new StaffAccountRequest(

                        mobile,

                        email,

                        roleCode
                )

        ).account();
    }


    private int countStaffAccounts() {

        return jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM auth_identities
                WHERE identity_type = 'STAFF'
                  AND (
                      email = ?
                      OR mobile_number = ?
                  )
                """,

                Integer.class,

                STAFF_EMAIL,

                STAFF_MOBILE
        );
    }


    // --------------------------------------------------
    // Authorized administrator test fixture
    // --------------------------------------------------

    private UUID createAuthorizedAdministrator() {

        UUID identityId = UUID.randomUUID();

        UUID roleId = jdbcTemplate.queryForObject("""
                SELECT id
                FROM auth_roles
                WHERE code = 'SUPER_ADMIN'
                  AND is_active = TRUE
                """,

                UUID.class
        );


        jdbcTemplate.update("""
                INSERT INTO auth_identities (

                    id,
                    identity_type,
                    email,
                    status,
                    created_at,
                    updated_at

                ) VALUES (

                    ?,
                    'STAFF',
                    ?,
                    'ACTIVE',
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP
                )
                """,

                identityId,

                CREATOR_EMAIL
        );


        String encodedPassword =
                passwordService.encodeNewPassword(
                        "Adm!Test29Q"
                );


        jdbcTemplate.update("""
                INSERT INTO auth_password_credentials (

                    identity_id,
                    identity_type,
                    password_hash,
                    must_change_password,
                    password_changed_at,
                    created_at

                ) VALUES (

                    ?,
                    'STAFF',
                    ?,
                    FALSE,
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP
                )
                """,

                identityId,

                encodedPassword
        );


        jdbcTemplate.update("""
                INSERT INTO auth_identity_roles (

                    identity_id,
                    role_id,
                    identity_type,
                    role_scope,
                    assigned_at

                ) VALUES (

                    ?,
                    ?,
                    'STAFF',
                    'ORGANIZATION',
                    CURRENT_TIMESTAMP
                )
                """,

                identityId,

                roleId
        );

        return identityId;
    }


    // --------------------------------------------------
    // Test data cleanup
    // --------------------------------------------------

    @AfterEach
    void cleanup() {

        if (!testDatabaseConfirmed) {

            return;
        }


        jdbcTemplate.update("""
                DELETE FROM auth_identity_roles
                WHERE identity_id IN (

                    SELECT id
                    FROM auth_identities
                    WHERE identity_type = 'STAFF'
                      AND (
                          email IN (?, ?)
                          OR mobile_number = ?
                      )
                )
                """,

                CREATOR_EMAIL,

                STAFF_EMAIL,

                STAFF_MOBILE
        );


        jdbcTemplate.update("""
                DELETE FROM auth_password_credentials
                WHERE identity_id IN (

                    SELECT id
                    FROM auth_identities
                    WHERE identity_type = 'STAFF'
                      AND (
                          email IN (?, ?)
                          OR mobile_number = ?
                      )
                )
                """,

                CREATOR_EMAIL,

                STAFF_EMAIL,

                STAFF_MOBILE
        );


        jdbcTemplate.update("""
                DELETE FROM auth_identities
                WHERE identity_type = 'STAFF'
                  AND (
                      email IN (?, ?)
                      OR mobile_number = ?
                  )
                """,

                CREATOR_EMAIL,

                STAFF_EMAIL,

                STAFF_MOBILE
        );
    }

    @Test
    void doesNotExposeTemporaryPasswordInDefaultJson() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );

        JsonMapper mapper =
                JsonMapper.builder().build();

        String json =
                mapper.writeValueAsString(
                        provisioning
                );


        assertFalse(
                json.contains(
                        provisioning.temporaryPassword()
                )
        );

        assertFalse(
                mapper.readTree(json)
                        .has("temporaryPassword")
        );
    }

    @Test
    void authenticatesNewStaffWithGeneratedTemporaryPassword() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );


        StaffAuthenticationResult result =
                authenticationService.authenticate(

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                provisioning.temporaryPassword()
                        )
                );


        assertEquals(

                provisioning.account().identityId(),

                result.identityId()
        );


        assertEquals(

                StaffAuthenticationStatus
                        .PASSWORD_CHANGE_REQUIRED,

                result.status()
        );


        assertTrue(
                result.requiresPasswordChange()
        );


        String status = jdbcTemplate.queryForObject("""
            SELECT status
            FROM auth_identities
            WHERE id = ?
            """,

                String.class,

                result.identityId()
        );


        assertEquals(
                "PENDING_ACTIVATION",
                status
        );
    }

    @Test
    void authenticatesStaffUsingMobileNumber() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );


        StaffAuthenticationResult result =
                authenticationService.authenticate(

                        new StaffLoginRequest(

                                STAFF_MOBILE,

                                provisioning.temporaryPassword()
                        )
                );


        assertEquals(

                provisioning.account().identityId(),

                result.identityId()
        );


        assertTrue(
                result.requiresPasswordChange()
        );
    }

    @Test
    void rejectsIncorrectStaffPassword() {

        staffAccountService.createStaff(

                creatorId,

                new StaffAccountRequest(

                        STAFF_MOBILE,

                        STAFF_EMAIL,

                        "ADMIN"
                )
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                "WrongPass82"
                        )
                )
        );


        assertEquals(

                "INVALID_CREDENTIALS",

                exception.getCode()
        );


        assertEquals(

                AveraException.Kind.UNAUTHORIZED,

                exception.getKind()
        );
    }


    @Test
    void rejectsDisabledStaffWithCorrectPassword() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );


        jdbcTemplate.update("""
            UPDATE auth_identities
            SET status = 'DISABLED'
            WHERE id = ?
            """,

                provisioning.account().identityId()
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                provisioning.temporaryPassword()
                        )
                )
        );


        assertEquals(

                "INVALID_CREDENTIALS",

                exception.getCode()
        );
    }

    @Test
    void authenticatesActiveStaffWithPermanentPassword() {

        StaffProvisioningResult provisioning =
                staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(

                                STAFF_MOBILE,

                                STAFF_EMAIL,

                                "ADMIN"
                        )
                );


        UUID identityId =
                provisioning.account().identityId();


        String permanentPassword = "River@82";


        String encodedPassword =
                passwordService.encodeNewPassword(
                        permanentPassword
                );


        // Simulate completed password activation for this test.

        jdbcTemplate.update("""
            UPDATE auth_password_credentials

            SET password_hash = ?,

                must_change_password = FALSE,

                password_changed_at = CURRENT_TIMESTAMP

            WHERE identity_id = ?
            """,

                encodedPassword,

                identityId
        );


        jdbcTemplate.update("""
            UPDATE auth_identities

            SET status = 'ACTIVE',

                updated_at = CURRENT_TIMESTAMP

            WHERE id = ?
            """,

                identityId
        );


        StaffAuthenticationResult result =
                authenticationService.authenticate(

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                permanentPassword
                        )
                );


        assertEquals(

                identityId,

                result.identityId()
        );


        assertEquals(

                StaffAuthenticationStatus.PASSWORD_VERIFIED,

                result.status()
        );


        assertFalse(
                result.requiresPasswordChange()
        );


        // The previous temporary password must no longer work.

        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                provisioning.temporaryPassword()
                        )
                )
        );


        assertEquals(

                "INVALID_CREDENTIALS",

                exception.getCode()
        );
    }


}