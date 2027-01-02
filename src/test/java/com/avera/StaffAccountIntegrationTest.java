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
import com.avera.auth.internal.dto.StaffPasswordChangeRequest;
import com.avera.auth.internal.dto.StaffPasswordChangeResult;
import com.avera.auth.internal.service.StaffPasswordChangeService;
import com.avera.auth.internal.dto.StaffPasswordResetResult;
import com.avera.auth.internal.service.StaffPasswordResetService;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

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
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.containsString;

import java.util.UUID;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {

        "avera.auth.staff-login.http-enabled=true"
})
@AutoConfigureMockMvc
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

    @Autowired
    private StaffPasswordChangeService passwordChangeService;

    @Autowired
    private StaffPasswordResetService passwordResetService;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtDecoder jwtDecoder;

    private InetAddress clientAddress;

    private UUID creatorId;

    private boolean testDatabaseConfirmed;

    private static final String PERMANENT_PASSWORD =
            "River@82";

    private static final String ALTERNATE_PASSWORD =
            "Hill@92x";


    @BeforeEach
    void setUp() throws Exception {

        String database = jdbcTemplate.queryForObject(

                "SELECT current_database()",

                String.class
        );

        assertEquals("avera_test", database);

        testDatabaseConfirmed = true;


        // Generate an isolated loopback address for this test.

        int random = UUID.randomUUID().hashCode();

        clientAddress = InetAddress.getByAddress(

                new byte[] {

                        127,

                        (byte) (random >>> 16),

                        (byte) (random >>> 8),

                        (byte) random
                }
        );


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


        // 1. Delete refresh token history.

        jdbcTemplate.update("""
            DELETE FROM auth_refresh_tokens
            WHERE session_id IN (

                SELECT s.id
                FROM auth_sessions s
                JOIN auth_identities ai
                    ON ai.id = s.identity_id
                WHERE ai.identity_type = 'STAFF'
                  AND (
                      ai.email IN (?, ?)
                      OR ai.mobile_number = ?
                  )
            )
            """,

                CREATOR_EMAIL,

                STAFF_EMAIL,

                STAFF_MOBILE
        );


        // 2. Delete session selection challenges.

        jdbcTemplate.update("""
            DELETE FROM auth_session_selection_challenges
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


        // 3. Delete authentication sessions.

        jdbcTemplate.update("""
            DELETE FROM auth_sessions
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


        // 4. Delete assigned roles.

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


        // 5. Delete password credentials.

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


        // 6. Delete test staff identities.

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
                authenticationService.authenticate(clientAddress,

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
                authenticationService.authenticate(clientAddress,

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

                () -> authenticationService.authenticate(clientAddress,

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

                () -> authenticationService.authenticate(clientAddress,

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
                authenticationService.authenticate(clientAddress,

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

                () -> authenticationService.authenticate(clientAddress,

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
    void changesTemporaryPasswordAndActivatesStaff() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        StaffPasswordChangeResult result =
                changeTemporaryPassword(

                        provisioning,

                        PERMANENT_PASSWORD
                );


        assertEquals(

                provisioning.account().identityId(),

                result.identityId()
        );

        assertEquals(
                IdentityStatus.ACTIVE,
                result.status()
        );

        assertFalse(
                result.mustChangePassword()
        );

        assertNotNull(
                result.passwordChangedAt()
        );


        String storedStatus =
                jdbcTemplate.queryForObject("""
                    SELECT status
                    FROM auth_identities
                    WHERE id = ?
                    """,

                        String.class,

                        result.identityId()
                );

        assertEquals("ACTIVE", storedStatus);


        Boolean mustChangePassword =
                jdbcTemplate.queryForObject("""
                    SELECT must_change_password
                    FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,

                        Boolean.class,

                        result.identityId()
                );

        assertEquals(false, mustChangePassword);


        String storedHash =
                jdbcTemplate.queryForObject("""
                    SELECT password_hash
                    FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,

                        String.class,

                        result.identityId()
                );


        assertTrue(

                passwordService.matches(

                        PERMANENT_PASSWORD,

                        storedHash
                )
        );

        assertFalse(

                passwordService.matches(

                        provisioning.temporaryPassword(),

                        storedHash
                )
        );


        StaffAuthenticationResult login =
                authenticationService.authenticate(clientAddress,

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                PERMANENT_PASSWORD
                        )
                );


        assertEquals(

                StaffAuthenticationStatus.PASSWORD_VERIFIED,

                login.status()
        );

        assertFalse(
                login.requiresPasswordChange()
        );
    }

    @Test
    void rejectsOldTemporaryPasswordAfterChange() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        changeTemporaryPassword(

                provisioning,

                PERMANENT_PASSWORD
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(clientAddress,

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
    void rejectsPasswordChangeWithIncorrectCurrentPassword() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordChangeService.changePassword(clientAddress,

                        new StaffPasswordChangeRequest(

                                STAFF_EMAIL,

                                "WrongPass82",

                                PERMANENT_PASSWORD
                        )
                )
        );


        assertEquals(

                "INVALID_CREDENTIALS",

                exception.getCode()
        );


        assertPendingActivation(
                provisioning.account().identityId()
        );
    }

    @Test
    void rejectsNewPasswordViolatingPasswordPolicy() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        AveraException exception = assertThrows(

                AveraException.class,

                () -> changeTemporaryPassword(

                        provisioning,

                        "short12"
                )
        );


        assertEquals(

                "INVALID_PASSWORD",

                exception.getCode()
        );


        assertPendingActivation(
                provisioning.account().identityId()
        );


        StaffAuthenticationResult login =
                authenticationService.authenticate(clientAddress,

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                provisioning.temporaryPassword()
                        )
                );


        assertTrue(
                login.requiresPasswordChange()
        );
    }

    @Test
    void rejectsReuseOfCurrentTemporaryPassword() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        AveraException exception = assertThrows(

                AveraException.class,

                () -> changeTemporaryPassword(

                        provisioning,

                        provisioning.temporaryPassword()
                )
        );


        assertEquals(

                "PASSWORD_REUSE_NOT_ALLOWED",

                exception.getCode()
        );


        assertPendingActivation(
                provisioning.account().identityId()
        );
    }

    @Test
    void rejectsMandatoryPasswordChangeWhenNotRequired() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        changeTemporaryPassword(

                provisioning,

                PERMANENT_PASSWORD
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordChangeService.changePassword(clientAddress,

                        new StaffPasswordChangeRequest(

                                STAFF_EMAIL,

                                PERMANENT_PASSWORD,

                                ALTERNATE_PASSWORD
                        )
                )
        );


        assertEquals(

                "PASSWORD_CHANGE_NOT_REQUIRED",

                exception.getCode()
        );
    }


    @Test
    void rejectsPasswordChangeForDisabledStaff() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        jdbcTemplate.update("""
            UPDATE auth_identities
            SET status = 'DISABLED'
            WHERE id = ?
            """,

                provisioning.account().identityId()
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> changeTemporaryPassword(

                        provisioning,

                        PERMANENT_PASSWORD
                )
        );


        assertEquals(

                "INVALID_CREDENTIALS",

                exception.getCode()
        );
    }

    @Test
    void allowsMandatoryPasswordChangeForActiveStaff() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        // Simulate an active employee after an admin password reset.

        jdbcTemplate.update("""
            UPDATE auth_identities
            SET status = 'ACTIVE'
            WHERE id = ?
            """,

                provisioning.account().identityId()
        );


        StaffPasswordChangeResult result =
                changeTemporaryPassword(

                        provisioning,

                        PERMANENT_PASSWORD
                );


        assertEquals(

                IdentityStatus.ACTIVE,

                result.status()
        );


        assertFalse(
                result.mustChangePassword()
        );
    }

    @Test
    void resetsActiveStaffPasswordSuccessfully() {

        StaffProvisioningResult provisioning =
                provisionStaff();

        changeTemporaryPassword(
                provisioning,
                PERMANENT_PASSWORD
        );

        UUID identityId =
                provisioning.account().identityId();


        StaffPasswordResetResult result =
                passwordResetService.resetPassword(

                        creatorId,

                        identityId
                );


        assertEquals(identityId, result.identityId());

        assertEquals(IdentityStatus.ACTIVE, result.status());

        assertTrue(result.mustChangePassword());

        assertNotNull(result.resetAt());

        assertEquals(15, result.temporaryPassword().length());


        String storedHash =
                jdbcTemplate.queryForObject("""
                    SELECT password_hash
                    FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,
                        String.class,
                        identityId
                );


        assertNotEquals(
                result.temporaryPassword(),
                storedHash
        );

        assertTrue(
                passwordService.matches(
                        result.temporaryPassword(),
                        storedHash
                )
        );

        assertFalse(
                passwordService.matches(
                        PERMANENT_PASSWORD,
                        storedHash
                )
        );


        // The previous permanent password must be rejected.

        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(clientAddress,
                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                PERMANENT_PASSWORD
                        )
                )
        );

        assertEquals(
                "INVALID_CREDENTIALS",
                exception.getCode()
        );


        // The new temporary password must be accepted.

        StaffAuthenticationResult login =
                authenticationService.authenticate(clientAddress,
                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                result.temporaryPassword()
                        )
                );

        assertEquals(
                StaffAuthenticationStatus.PASSWORD_CHANGE_REQUIRED,
                login.status()
        );


        // Employee completes mandatory password change again.

        StaffPasswordChangeResult passwordChange =
                passwordChangeService.changePassword(clientAddress,
                        new StaffPasswordChangeRequest(
                                STAFF_EMAIL,
                                result.temporaryPassword(),
                                ALTERNATE_PASSWORD
                        )
                );

        assertEquals(
                IdentityStatus.ACTIVE,
                passwordChange.status()
        );

        assertFalse(passwordChange.mustChangePassword());


        StaffAuthenticationResult finalLogin =
                authenticationService.authenticate(clientAddress,
                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                ALTERNATE_PASSWORD
                        )
                );

        assertEquals(
                StaffAuthenticationStatus.PASSWORD_VERIFIED,
                finalLogin.status()
        );
    }


    @Test
    void resetsPendingStaffTemporaryPassword() {

        StaffProvisioningResult provisioning =
                provisionStaff();

        UUID identityId =
                provisioning.account().identityId();


        StaffPasswordResetResult result =
                passwordResetService.resetPassword(
                        creatorId,
                        identityId
                );


        assertEquals(
                IdentityStatus.PENDING_ACTIVATION,
                result.status()
        );

        assertTrue(result.mustChangePassword());

        assertNotEquals(
                provisioning.temporaryPassword(),
                result.temporaryPassword()
        );

        assertPendingActivation(identityId);


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(clientAddress,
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


        StaffAuthenticationResult login =
                authenticationService.authenticate(clientAddress,
                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                result.temporaryPassword()
                        )
                );

        assertTrue(login.requiresPasswordChange());
    }

    @Test
    void rejectsPasswordResetForDisabledStaff() {

        StaffProvisioningResult provisioning =
                provisionStaff();

        UUID identityId =
                provisioning.account().identityId();


        jdbcTemplate.update("""
            UPDATE auth_identities
            SET status = 'DISABLED'
            WHERE id = ?
            """,
                identityId
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(
                        creatorId,
                        identityId
                )
        );

        assertEquals(
                "STAFF_ACCOUNT_UNAVAILABLE",
                exception.getCode()
        );
    }


    @Test
    void rejectsUnauthorizedPasswordReset() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(
                        UUID.randomUUID(),
                        provisioning.account().identityId()
                )
        );

        assertEquals(
                "STAFF_PASSWORD_RESET_FORBIDDEN",
                exception.getCode()
        );

        assertEquals(
                AveraException.Kind.FORBIDDEN,
                exception.getKind()
        );
    }

    @Test
    void rejectsAdministratorSelfPasswordReset() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(
                        creatorId,
                        creatorId
                )
        );

        assertEquals(
                "STAFF_PASSWORD_RESET_FORBIDDEN",
                exception.getCode()
        );
    }

    @Test
    void rejectsPasswordResetForAnotherSuperAdmin() {

        StaffProvisioningResult provisioning =
                provisionStaff();

        UUID targetId =
                provisioning.account().identityId();


        // Assign SUPER_ADMIN exclusively for this test.

        UUID superAdminRoleId =
                jdbcTemplate.queryForObject("""
                    SELECT id
                    FROM auth_roles
                    WHERE code = 'SUPER_ADMIN'
                    """,
                        UUID.class
                );


        jdbcTemplate.update("""
            UPDATE auth_identity_roles
            SET role_id = ?
            WHERE identity_id = ?
            """,
                superAdminRoleId,
                targetId
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(
                        creatorId,
                        targetId
                )
        );

        assertEquals(
                "STAFF_PASSWORD_RESET_FORBIDDEN",
                exception.getCode()
        );
    }

    @Test
    void rejectsPasswordResetByRestrictedAdministrator() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        jdbcTemplate.update("""
            UPDATE auth_password_credentials
            SET must_change_password = TRUE
            WHERE identity_id = ?
            """,
                creatorId
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(
                        creatorId,
                        provisioning.account().identityId()
                )
        );

        assertEquals(
                "STAFF_PASSWORD_RESET_FORBIDDEN",
                exception.getCode()
        );
    }


    @Test
    void rejectsPasswordResetForUnknownStaff() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(
                        creatorId,
                        UUID.randomUUID()
                )
        );

        assertEquals(
                "STAFF_ACCOUNT_NOT_FOUND",
                exception.getCode()
        );

        assertEquals(
                AveraException.Kind.NOT_FOUND,
                exception.getKind()
        );
    }

    @Test
    void rollsBackPasswordResetOnTransactionFailure() {

        StaffProvisioningResult provisioning =
                provisionStaff();

        UUID identityId =
                provisioning.account().identityId();

        changeTemporaryPassword(
                provisioning,
                PERMANENT_PASSWORD
        );


        TransactionTemplate transactionTemplate =
                new TransactionTemplate(
                        transactionManager
                );

        String[] generatedPassword = new String[1];


        assertThrows(

                IllegalStateException.class,

                () -> transactionTemplate.execute(status -> {

                    StaffPasswordResetResult result =
                            passwordResetService.resetPassword(
                                    creatorId,
                                    identityId
                            );

                    generatedPassword[0] =
                            result.temporaryPassword();

                    throw new IllegalStateException(
                            "SIMULATED_TRANSACTION_FAILURE"
                    );
                })
        );


        assertNotNull(generatedPassword[0]);


        // Existing password should remain valid after rollback.

        StaffAuthenticationResult login =
                authenticationService.authenticate(clientAddress,
                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                PERMANENT_PASSWORD
                        )
                );

        assertEquals(
                StaffAuthenticationStatus.PASSWORD_VERIFIED,
                login.status()
        );

        assertFalse(login.requiresPasswordChange());


        // Rolled-back temporary password must be invalid.

        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(clientAddress,
                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                generatedPassword[0]
                        )
                )
        );

        assertEquals(
                "INVALID_CREDENTIALS",
                exception.getCode()
        );
    }




    @Test
    void allowsOnlyOneConcurrentTemporaryPasswordChange()
            throws Exception {

        StaffProvisioningResult provisioning =
                provisionStaff();


        try (var executor =
                     Executors.newFixedThreadPool(2)) {

            CountDownLatch ready =
                    new CountDownLatch(2);

            CountDownLatch start =
                    new CountDownLatch(1);


            Callable<String> operation = () -> {

                ready.countDown();

                if (!start.await(10, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "Concurrent test start timeout"
                    );
                }


                try {

                    changeTemporaryPassword(

                            provisioning,

                            PERMANENT_PASSWORD
                    );

                    return "SUCCESS";

                } catch (AveraException ex) {

                    return ex.getCode();
                }
            };


            var first = executor.submit(operation);

            var second = executor.submit(operation);


            boolean bothReady =
                    ready.await(10, TimeUnit.SECONDS);

            start.countDown();

            assertTrue(bothReady);


            String firstResult =
                    first.get(20, TimeUnit.SECONDS);

            String secondResult =
                    second.get(20, TimeUnit.SECONDS);


            List<String> results =
                    java.util.stream.Stream.of(

                            firstResult,

                            secondResult

                    ).sorted().toList();


            assertEquals(

                    List.of(
                            "INVALID_CREDENTIALS",
                            "SUCCESS"
                    ),

                    results
            );
        }


        StaffAuthenticationResult login =
                authenticationService.authenticate(clientAddress,

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                PERMANENT_PASSWORD
                        )
                );


        assertEquals(

                StaffAuthenticationStatus.PASSWORD_VERIFIED,

                login.status()
        );


        assertFalse(
                login.requiresPasswordChange()
        );
    }





    private StaffProvisioningResult provisionStaff() {

        return staffAccountService.createStaff(

                creatorId,

                new StaffAccountRequest(

                        STAFF_MOBILE,

                        STAFF_EMAIL,

                        "ADMIN"
                )
        );
    }


    private StaffPasswordChangeResult changeTemporaryPassword(

            StaffProvisioningResult provisioning,

            String newPassword
    ) {

        return passwordChangeService.changePassword(

                clientAddress,

                new StaffPasswordChangeRequest(

                        STAFF_EMAIL,

                        provisioning.temporaryPassword(),

                        newPassword
                )
        );
    }


    private void assertPendingActivation(UUID identityId) {

        String status = jdbcTemplate.queryForObject("""
            SELECT status
            FROM auth_identities
            WHERE id = ?
            """,

                String.class,

                identityId
        );

        Boolean mustChangePassword =
                jdbcTemplate.queryForObject("""
                    SELECT must_change_password
                    FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,

                        Boolean.class,

                        identityId
                );

        assertEquals("PENDING_ACTIVATION", status);

        assertEquals(true, mustChangePassword);
    }

    @Test
    void sharesRateLimitAcrossLoginAndPasswordChange() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        // Consume all 10 available authentication attempts.

        for (int i = 0; i < 10; i++) {

            String identifier = i % 2 == 0

                    ? STAFF_EMAIL

                    : STAFF_MOBILE;


            AveraException exception = assertThrows(

                    AveraException.class,

                    () -> authenticationService.authenticate(

                            clientAddress,

                            new StaffLoginRequest(

                                    identifier,

                                    "WrongPass82"
                            )
                    )
            );


            assertEquals(

                    "INVALID_CREDENTIALS",

                    exception.getCode()
            );
        }


        // Even the correct password is temporarily restricted.

        AveraException loginException = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        clientAddress,

                        new StaffLoginRequest(

                                STAFF_EMAIL,

                                provisioning.temporaryPassword()
                        )
                )
        );

        assertEquals(

                "STAFF_LOGIN_RATE_LIMITED",

                loginException.getCode()
        );


        // Mandatory password change must also be restricted.

        AveraException changeException = assertThrows(

                AveraException.class,

                () -> changeTemporaryPassword(

                        provisioning,

                        PERMANENT_PASSWORD
                )
        );

        assertEquals(

                "STAFF_LOGIN_RATE_LIMITED",

                changeException.getCode()
        );


        // Account has not been permanently disabled.

        assertPendingActivation(
                provisioning.account().identityId()
        );
    }

    private org.springframework.test.web.servlet.ResultActions
    performStaffLogin(String password) throws Exception {

        String json = JsonMapper.builder().build()

                .writeValueAsString(

                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                password
                        )
                );


        return mockMvc.perform(

                post("/api/v1/auth/staff/login")

                        .with(request -> {

                            request.setRemoteAddr(
                                    clientAddress.getHostAddress()
                            );

                            return request;
                        })

                        .contentType("application/json")

                        .content(json)

        ).andExpect(result -> {

            int status =
                    result.getResponse().getStatus();


            if (status >= 400) {

                jsonPath("$.accessToken")
                        .doesNotExist()
                        .match(result);

                jsonPath("$.refreshToken")
                        .doesNotExist()
                        .match(result);
            }


            assertNull(
                    result.getRequest().getSession(false)
            );
        });
    }

    @Test
    void completesStaffActivationThroughHttpApis()
            throws Exception {

        StaffProvisioningResult provisioning =
                provisionStaff();


        UUID expectedIdentityId =
                provisioning.account().identityId();


        // 1. Login using generated temporary password.

        performStaffLogin(
                provisioning.temporaryPassword()
        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("PASSWORD_CHANGE_REQUIRED"))

                .andExpect(jsonPath("$.mustChangePassword")
                        .value(true))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(false))

                .andExpect(jsonPath("$.sessionId")
                        .doesNotExist())

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.tokenType")
                        .doesNotExist())

                .andExpect(jsonPath("$.expiresIn")
                        .doesNotExist())

                .andExpect(jsonPath("$.refreshToken")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));


        assertEquals(

                0,

                countActiveSessions(expectedIdentityId)
        );


        // 2. Complete mandatory password change.

        performStaffPasswordChange(

                provisioning.temporaryPassword(),

                PERMANENT_PASSWORD

        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("PASSWORD_CHANGED"))

                .andExpect(jsonPath("$.accountStatus")
                        .value("ACTIVE"))

                .andExpect(jsonPath("$.mustChangePassword")
                        .value(false))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(false))

                .andExpect(jsonPath("$.sessionId")
                        .doesNotExist())

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.refreshToken")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));


        assertEquals(

                0,

                countActiveSessions(expectedIdentityId)
        );


        // 3. Old temporary password must be rejected.

        performStaffLogin(
                provisioning.temporaryPassword()
        )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_CREDENTIALS"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.refreshToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.sessionId")
                        .doesNotExist());


        assertEquals(

                0,

                countActiveSessions(expectedIdentityId)
        );


        // 4. Login using the new permanent password.

        MvcResult result =
                performStaffLogin(PERMANENT_PASSWORD)

                        .andExpect(status().isOk())

                        .andExpect(jsonPath("$.status")
                                .value("PASSWORD_VERIFIED"))

                        .andExpect(jsonPath("$.mustChangePassword")
                                .value(false))

                        .andExpect(jsonPath("$.sessionIssued")
                                .value(true))

                        .andExpect(jsonPath("$.sessionId")
                                .isNotEmpty())

                        .andExpect(jsonPath("$.accessToken")
                                .isNotEmpty())

                        .andExpect(jsonPath("$.tokenType")
                                .value("Bearer"))

                        .andExpect(jsonPath("$.expiresIn")
                                .value(900))

                        .andExpect(jsonPath("$.refreshToken")
                                .isNotEmpty())

                        .andExpect(jsonPath("$.identityId")
                                .doesNotExist())

                        .andExpect(header().string(
                                "Cache-Control",
                                containsString("no-store")
                        ))

                        .andExpect(response ->
                                assertNull(
                                        response.getRequest()
                                                .getSession(false)
                                )
                        )

                        .andReturn();


        // 5. Extract session authentication tokens.

        JsonMapper mapper =
                JsonMapper.builder().build();


        String responseBody =
                result.getResponse()
                        .getContentAsString();


        var response = mapper.readTree(responseBody);


        String accessToken =
                response.get("accessToken").asText();

        String refreshToken =
                response.get("refreshToken").asText();

        String sessionId =
                response.get("sessionId").asText();


        assertNotNull(accessToken);

        assertFalse(accessToken.isBlank());


        assertTrue(
                refreshToken.startsWith("avrt_")
        );

        assertEquals(48, refreshToken.length());


        assertEquals(

                sessionId,

                UUID.fromString(sessionId).toString()
        );


        // 6. Verify JWT signature and claims.

        Jwt decoded =
                jwtDecoder.decode(accessToken);


        assertEquals(

                expectedIdentityId.toString(),

                decoded.getSubject()
        );


        assertEquals(

                "STAFF",

                decoded.getClaimAsString("identity_type")
        );


        assertEquals(

                "access",

                decoded.getClaimAsString("token_use")
        );


        assertEquals(

                sessionId,

                decoded.getClaimAsString("sid")
        );


        assertEquals(

                "avera-test",

                decoded.getClaimAsString("iss")
        );


        assertEquals(

                List.of("avera-api-test"),

                decoded.getAudience()
        );


        assertEquals(

                "RS256",

                decoded.getHeaders().get("alg")
        );


        assertNotNull(decoded.getId());

        assertNotNull(decoded.getIssuedAt());

        assertNotNull(decoded.getExpiresAt());


        assertEquals(

                900L,

                java.time.Duration.between(

                        decoded.getIssuedAt(),

                        decoded.getExpiresAt()

                ).getSeconds()
        );


        assertEquals(

                decoded.getId(),

                UUID.fromString(decoded.getId()).toString()
        );


        // 7. Verify persistent session creation.

        assertEquals(

                1,

                countActiveSessions(expectedIdentityId)
        );


        Integer matchingSessions =
                jdbcTemplate.queryForObject("""
                    SELECT COUNT(*)
                    FROM auth_sessions
                    WHERE id = ?
                      AND identity_id = ?
                      AND identity_type = 'STAFF'
                      AND status = 'ACTIVE'
                    """,

                        Integer.class,

                        UUID.fromString(sessionId),

                        expectedIdentityId
                );


        assertEquals(1, matchingSessions);


        Integer activeRefreshTokens =
                jdbcTemplate.queryForObject("""
                    SELECT COUNT(*)
                    FROM auth_refresh_tokens
                    WHERE session_id = ?
                      AND status = 'ACTIVE'
                    """,

                        Integer.class,

                        UUID.fromString(sessionId)
                );


        assertEquals(1, activeRefreshTokens);
    }

    @Test
    void enforcesStaffLoginRateLimitThroughHttp()
            throws Exception {

        StaffProvisioningResult provisioning =
                provisionStaff();


        for (int i = 0; i < 10; i++) {

            performStaffLogin("WrongPass82")

                    .andExpect(status().isUnauthorized())

                    .andExpect(jsonPath("$.code")
                            .value("INVALID_CREDENTIALS"))

                    .andExpect(jsonPath("$.accessToken")
                            .doesNotExist());
        }


        performStaffLogin(
                provisioning.temporaryPassword()
        )

                .andExpect(status().isTooManyRequests())

                .andExpect(jsonPath("$.code")
                        .value("STAFF_LOGIN_RATE_LIMITED"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        performStaffPasswordChange(

                provisioning.temporaryPassword(),

                PERMANENT_PASSWORD

        )

                .andExpect(status().isTooManyRequests())

                .andExpect(jsonPath("$.code")
                        .value("STAFF_LOGIN_RATE_LIMITED"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        assertPendingActivation(
                provisioning.account().identityId()
        );
    }

    private org.springframework.test.web.servlet.ResultActions
    performStaffPasswordChange(

            String currentPassword,

            String newPassword

    ) throws Exception {

        String json = JsonMapper.builder().build()

                .writeValueAsString(

                        new StaffPasswordChangeRequest(

                                STAFF_EMAIL,

                                currentPassword,

                                newPassword
                        )
                );

        return mockMvc.perform(

                post("/api/v1/auth/staff/password/change")

                        .with(request -> {

                            request.setRemoteAddr(
                                    clientAddress.getHostAddress()
                            );

                            return request;
                        })

                        .contentType("application/json")

                        .content(json)
        );
    }

    @Test
    void maintainsCustomerAndStaffAuthenticationIsolation() {

        UUID customerIdentityId = UUID.randomUUID();

        jdbcTemplate.update("""
            INSERT INTO auth_identities (
                id,
                identity_type,
                mobile_number,
                mobile_verified_at,
                status,
                created_at,
                updated_at
            )
            VALUES (
                ?,
                'CUSTOMER',
                ?,
                CURRENT_TIMESTAMP,
                'ACTIVE',
                CURRENT_TIMESTAMP,
                CURRENT_TIMESTAMP
            )
            """,
                customerIdentityId,
                STAFF_MOBILE
        );

        try {

            // Customer identity alone cannot authenticate as staff.

            AveraException exception = assertThrows(

                    AveraException.class,

                    () -> authenticationService.authenticate(

                            clientAddress,

                            new StaffLoginRequest(
                                    STAFF_MOBILE,
                                    PERMANENT_PASSWORD
                            )
                    )
            );

            assertEquals(
                    "INVALID_CREDENTIALS",
                    exception.getCode()
            );


            // Create a separate staff identity using the same mobile.

            StaffProvisioningResult provisioning =
                    provisionStaff();

            assertNotEquals(
                    customerIdentityId,
                    provisioning.account().identityId()
            );


            // Authentication must resolve the STAFF identity.

            StaffAuthenticationResult result =
                    authenticationService.authenticate(

                            clientAddress,

                            new StaffLoginRequest(
                                    STAFF_MOBILE,
                                    provisioning.temporaryPassword()
                            )
                    );

            assertEquals(
                    provisioning.account().identityId(),
                    result.identityId()
            );

            assertTrue(result.requiresPasswordChange());

        } finally {

            jdbcTemplate.update("""
                DELETE FROM auth_identities
                WHERE id = ?
                  AND identity_type = 'CUSTOMER'
                """,
                    customerIdentityId
            );
        }
    }


    @Test
    void rejectsStaffManagementByOrdinaryAdministrator() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        UUID adminRoleId = jdbcTemplate.queryForObject("""
            SELECT id
            FROM auth_roles
            WHERE code = 'ADMIN'
            """,
                UUID.class
        );


        // Remove the test creator's SUPER_ADMIN privileges.

        jdbcTemplate.update("""
            UPDATE auth_identity_roles
            SET role_id = ?
            WHERE identity_id = ?
            """,
                adminRoleId,
                creatorId
        );


        // Attempt unauthorized account creation.

        AveraException creationException = assertThrows(

                AveraException.class,

                () -> staffAccountService.createStaff(

                        creatorId,

                        new StaffAccountRequest(
                                STAFF_MOBILE,
                                STAFF_EMAIL,
                                "ADMIN"
                        )
                )
        );

        assertEquals(
                "STAFF_CREATION_FORBIDDEN",
                creationException.getCode()
        );


        // Attempt unauthorized password reset.

        AveraException resetException = assertThrows(

                AveraException.class,

                () -> passwordResetService.resetPassword(

                        creatorId,

                        provisioning.account().identityId()
                )
        );

        assertEquals(
                "STAFF_PASSWORD_RESET_FORBIDDEN",
                resetException.getCode()
        );


        // Verify that the rejected reset did not modify the password.

        StaffAuthenticationResult result =
                authenticationService.authenticate(

                        clientAddress,

                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                provisioning.temporaryPassword()
                        )
                );

        assertTrue(result.requiresPasswordChange());
    }


    @Test
    void protectsGeneratedResetPasswordFromAccidentalExposure() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        StaffPasswordResetResult result =
                passwordResetService.resetPassword(

                        creatorId,

                        provisioning.account().identityId()
                );


        String temporaryPassword =
                result.temporaryPassword();

        assertNotNull(temporaryPassword);

        assertEquals(15, temporaryPassword.length());


        // Verify normal object logging is redacted.

        assertFalse(
                result.toString().contains(temporaryPassword)
        );

        assertTrue(
                result.toString().contains(
                        "temporaryPassword=REDACTED"
                )
        );


        // Verify default JSON serialization is redacted.

        JsonMapper mapper = JsonMapper.builder().build();

        String json = mapper.writeValueAsString(result);

        assertFalse(
                json.contains(temporaryPassword)
        );

        assertFalse(
                mapper.readTree(json)
                        .has("temporaryPassword")
        );
    }


    @Test
    void countsSuccessfulAuthenticationAttemptsTowardsRateLimit() {

        StaffProvisioningResult provisioning =
                provisionStaff();


        for (int i = 0; i < 10; i++) {

            StaffAuthenticationResult result =
                    authenticationService.authenticate(

                            clientAddress,

                            new StaffLoginRequest(
                                    STAFF_EMAIL,
                                    provisioning.temporaryPassword()
                            )
                    );

            assertTrue(result.requiresPasswordChange());
        }


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        clientAddress,

                        new StaffLoginRequest(
                                STAFF_EMAIL,
                                provisioning.temporaryPassword()
                        )
                )
        );


        assertEquals(
                "STAFF_LOGIN_RATE_LIMITED",
                exception.getCode()
        );

        assertEquals(
                AveraException.Kind.TOO_MANY_REQUESTS,
                exception.getKind()
        );


        assertPendingActivation(
                provisioning.account().identityId()
        );
    }


    private int countActiveSessions(UUID identityId) {

        return jdbcTemplate.queryForObject("""
            SELECT COUNT(*)
            FROM auth_sessions
            WHERE identity_id = ?
              AND status = 'ACTIVE'
            """,

                Integer.class,

                identityId
        );
    }



}