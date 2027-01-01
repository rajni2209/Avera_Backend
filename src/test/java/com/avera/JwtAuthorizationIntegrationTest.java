package com.avera;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.CustomerAuthenticationResult;

import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;

import com.avera.auth.internal.jwt.JwtTokenService;
import com.avera.auth.internal.password.StaffPasswordService;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.JdbcTemplate;

import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;

import static org.junit.jupiter.api.Assertions.*;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtAuthorizationIntegrationTest {

    private static final String ME_URL =
            "/api/v1/auth/me";

    private static final String CUSTOMER_URL =
            "/api/v1/auth/verification/customer";

    private static final String STAFF_URL =
            "/api/v1/auth/verification/staff";

    private static final String STAFF_CREATE_URL =
            "/api/v1/auth/verification/staff-create";

    private static final String CUSTOMER_PROFILE_URL =
            "/api/v1/auth/verification/customer-profile";


    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private JwtTokenService tokenService;

    @Autowired
    private StaffPasswordService passwordService;


    private final List<UUID> createdIdentities =
            new ArrayList<>();

    private boolean testDatabaseConfirmed;


    @BeforeEach
    void setUp() {

        String database =
                jdbcTemplate.queryForObject(

                        "SELECT current_database()",

                        String.class
                );

        assertEquals("avera_test", database);

        testDatabaseConfirmed = true;
    }


    @AfterEach
    void cleanUp() {

        if (!testDatabaseConfirmed) {

            return;
        }


        for (UUID identityId : createdIdentities) {

            jdbcTemplate.update("""
                    DELETE FROM auth_identity_roles
                    WHERE identity_id = ?
                    """,
                    identityId
            );


            jdbcTemplate.update("""
                    DELETE FROM auth_password_credentials
                    WHERE identity_id = ?
                    """,
                    identityId
            );


            jdbcTemplate.update("""
                    DELETE FROM auth_identities
                    WHERE id = ?
                    """,
                    identityId
            );
        }


        createdIdentities.clear();
    }


    // TEST 1: All protected endpoints require authentication.

    @Test
    void rejectsAnonymousAccessToProtectedEndpoints()
            throws Exception {

        for (String endpoint : List.of(

                ME_URL,

                CUSTOMER_URL,

                STAFF_URL,

                STAFF_CREATE_URL,

                CUSTOMER_PROFILE_URL
        )) {

            mockMvc.perform(get(endpoint))

                    .andExpect(status().isUnauthorized())

                    .andExpect(jsonPath("$.requestId")
                            .exists());
        }
    }


    // TEST 2: Reject malformed JWT.

    @Test
    void rejectsInvalidBearerToken()
            throws Exception {

        performGet(

                ME_URL,

                "invalid.jwt.token"

        )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.requestId")
                        .exists());
    }


    // TEST 3: Customer identity response.

    @Test
    void returnsAuthenticatedCustomerIdentity()
            throws Exception {

        UUID identityId = createCustomer(true);

        String token = issueCustomerToken(identityId);


        performGet(ME_URL, token)

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.identityId")
                        .value(identityId.toString()))

                .andExpect(jsonPath("$.identityType")
                        .value("CUSTOMER"))

                .andExpect(jsonPath("$.permissions")
                        .value(hasItem(
                                "CUSTOMER_PROFILE_READ_SELF"
                        )))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.tokenId")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));
    }


    // TEST 4: Staff identity response.

    @Test
    void returnsAuthenticatedStaffIdentity()
            throws Exception {

        UUID identityId = createStaff("ADMIN");

        String token = issueStaffToken(identityId);


        performGet(ME_URL, token)

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.identityId")
                        .value(identityId.toString()))

                .andExpect(jsonPath("$.identityType")
                        .value("STAFF"))

                .andExpect(jsonPath("$.permissions")
                        .isArray());
    }


    // TEST 5: Customer can access customer endpoint.

    @Test
    void permitsCustomerIdentityEndpoint()
            throws Exception {

        UUID identityId = createCustomer(true);


        performGet(

                CUSTOMER_URL,

                issueCustomerToken(identityId)

        ).andExpect(status().isOk());
    }


    // TEST 6: Customer cannot access staff endpoint.

    @Test
    void rejectsCustomerAccessToStaffEndpoint()
            throws Exception {

        UUID identityId = createCustomer(true);


        performGet(

                STAFF_URL,

                issueCustomerToken(identityId)

        ).andExpect(status().isForbidden());
    }


    // TEST 7: Staff can access staff endpoint.

    @Test
    void permitsStaffIdentityEndpoint()
            throws Exception {

        UUID identityId = createStaff("ADMIN");


        performGet(

                STAFF_URL,

                issueStaffToken(identityId)

        ).andExpect(status().isOk());
    }


    // TEST 8: Staff cannot access customer endpoint.

    @Test
    void rejectsStaffAccessToCustomerEndpoint()
            throws Exception {

        UUID identityId = createStaff("SUPER_ADMIN");


        performGet(

                CUSTOMER_URL,

                issueStaffToken(identityId)

        ).andExpect(status().isForbidden());
    }


    // TEST 9: Customer has profile read permission.

    @Test
    void permitsCustomerWithProfileReadPermission()
            throws Exception {

        UUID identityId = createCustomer(true);


        performGet(

                CUSTOMER_PROFILE_URL,

                issueCustomerToken(identityId)

        ).andExpect(status().isOk());
    }


    // TEST 10: Customer without role has no profile permission.

    @Test
    void rejectsCustomerWithoutProfileReadPermission()
            throws Exception {

        UUID identityId = createCustomer(false);

        String token = issueCustomerToken(identityId);


        performGet(CUSTOMER_URL, token)

                .andExpect(status().isOk());


        performGet(CUSTOMER_PROFILE_URL, token)

                .andExpect(status().isForbidden());
    }


    // TEST 11: Staff cannot access customer profile endpoint.

    @Test
    void rejectsStaffAccessToCustomerProfilePermission()
            throws Exception {

        UUID identityId = createStaff("SUPER_ADMIN");


        performGet(

                CUSTOMER_PROFILE_URL,

                issueStaffToken(identityId)

        ).andExpect(status().isForbidden());
    }


    // TEST 12: SUPER_ADMIN has staff creation permission.

    @Test
    void permitsSuperAdminWithStaffCreationPermission()
            throws Exception {

        UUID identityId = createStaff("SUPER_ADMIN");


        performGet(

                STAFF_CREATE_URL,

                issueStaffToken(identityId)

        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.permissions")
                        .value(hasItem("STAFF_CREATE")));
    }


    // TEST 13: Ordinary ADMIN cannot create staff.

    @Test
    void rejectsAdminWithoutStaffCreationPermission()
            throws Exception {

        UUID identityId = createStaff("ADMIN");

        String token = issueStaffToken(identityId);


        performGet(STAFF_URL, token)

                .andExpect(status().isOk());


        performGet(STAFF_CREATE_URL, token)

                .andExpect(status().isForbidden());
    }


    // TEST 14: Customer cannot create staff.

    @Test
    void rejectsCustomerAccessToStaffCreationPermission()
            throws Exception {

        UUID identityId = createCustomer(true);


        performGet(

                STAFF_CREATE_URL,

                issueCustomerToken(identityId)

        ).andExpect(status().isForbidden());
    }


    // TEST 15: Permissions are refreshed on every request.

    @Test
    void removesAccessImmediatelyAfterRoleRemoval()
            throws Exception {

        UUID identityId = createStaff("SUPER_ADMIN");

        String token = issueStaffToken(identityId);


        performGet(STAFF_CREATE_URL, token)

                .andExpect(status().isOk());


        jdbcTemplate.update("""
                DELETE FROM auth_identity_roles
                WHERE identity_id = ?
                """,
                identityId
        );


        // Identity is still authenticated.

        performGet(STAFF_URL, token)

                .andExpect(status().isOk());


        // Previously granted permission is no longer available.

        performGet(STAFF_CREATE_URL, token)

                .andExpect(status().isForbidden());


        performGet(ME_URL, token)

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.permissions")
                        .isEmpty());
    }


    // TEST 16: Disabled customer token is rejected.

    @Test
    void rejectsPreviouslyIssuedTokenAfterCustomerDisable()
            throws Exception {

        UUID identityId = createCustomer(true);

        String token = issueCustomerToken(identityId);


        performGet(ME_URL, token)

                .andExpect(status().isOk());


        disableIdentity(identityId);


        performGet(ME_URL, token)

                .andExpect(status().isUnauthorized());
    }


    // TEST 17: Disabled staff token is rejected.

    @Test
    void rejectsPreviouslyIssuedTokenAfterStaffDisable()
            throws Exception {

        UUID identityId = createStaff("ADMIN");

        String token = issueStaffToken(identityId);


        performGet(STAFF_URL, token)

                .andExpect(status().isOk());


        disableIdentity(identityId);


        performGet(STAFF_URL, token)

                .andExpect(status().isUnauthorized());
    }


    // TEST 18: Staff requiring password change cannot use old JWT.

    @Test
    void rejectsStaffTokenWhenPasswordChangeBecomesRequired()
            throws Exception {

        UUID identityId = createStaff("SUPER_ADMIN");

        String token = issueStaffToken(identityId);


        performGet(STAFF_CREATE_URL, token)

                .andExpect(status().isOk());


        jdbcTemplate.update("""
                UPDATE auth_password_credentials
                SET must_change_password = TRUE
                WHERE identity_id = ?
                """,
                identityId
        );


        performGet(ME_URL, token)

                .andExpect(status().isUnauthorized());


        performGet(STAFF_CREATE_URL, token)

                .andExpect(status().isUnauthorized());
    }


    // TEST 19: Actual staff management remains denied.

    @Test
    void deniesActualStaffManagementEvenForSuperAdmin()
            throws Exception {

        UUID identityId = createStaff("SUPER_ADMIN");

        String token = issueStaffToken(identityId);


        mockMvc.perform(

                        post("/api/v1/auth/staff/accounts")

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + token
                                )

                                .contentType("application/json")

                                .content("{}")
                )

                .andExpect(status().isForbidden());


        mockMvc.perform(

                        post("/api/v1/auth/staff/password/reset")

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + token
                                )

                                .contentType("application/json")

                                .content("{}")
                )

                .andExpect(status().isForbidden());
    }


    // TEST 20: Authentication remains stateless.

    @Test
    void doesNotCreateHttpSessionForProtectedRequests()
            throws Exception {

        UUID identityId = createCustomer(true);

        String token = issueCustomerToken(identityId);


        performGet(ME_URL, token)

                .andExpect(status().isOk())

                .andExpect(result ->

                        assertNull(
                                result.getRequest()
                                        .getSession(false)
                        )
                );


        mockMvc.perform(get(ME_URL))

                .andExpect(status().isUnauthorized());
    }


    // TEST 21: Untrusted remote clients cannot use verification APIs.

    @Test
    void rejectsNonLoopbackVerificationRequest()
            throws Exception {

        UUID identityId = createCustomer(true);

        String token = issueCustomerToken(identityId);


        mockMvc.perform(

                        get(ME_URL)

                                .with(request -> {

                                    request.setRemoteAddr(
                                            "203.0.113.20"
                                    );

                                    return request;
                                })

                                .header(
                                        "X-Forwarded-For",
                                        "127.0.0.1"
                                )

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + token
                                )
                )

                .andExpect(status().isForbidden());
    }


    // TEST 22: Identity type in JWT must match database identity.

    @Test
    void rejectsTokenWithMismatchedIdentityType()
            throws Exception {

        UUID staffIdentityId = createStaff("ADMIN");


        String incorrectToken =
                issueCustomerToken(staffIdentityId);


        performGet(ME_URL, incorrectToken)

                .andExpect(status().isUnauthorized());
    }


    // TEST 23: Newly assigned permission becomes available.

    @Test
    void grantsNewPermissionsWithoutReissuingToken()
            throws Exception {

        UUID identityId = createCustomer(false);

        String token = issueCustomerToken(identityId);


        performGet(CUSTOMER_PROFILE_URL, token)

                .andExpect(status().isForbidden());


        assignRole(identityId, "CUSTOMER");


        performGet(CUSTOMER_PROFILE_URL, token)

                .andExpect(status().isOk());
    }


    // TEST 24: Unsupported HTTP method remains denied.

    @Test
    void rejectsPostRequestToReadOnlyVerificationEndpoint()
            throws Exception {

        UUID identityId = createCustomer(true);

        String token = issueCustomerToken(identityId);


        mockMvc.perform(

                        post(ME_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + token
                                )
                )

                .andExpect(status().isForbidden());
    }


    // -------------------------------------------------
    // Request helper
    // -------------------------------------------------

    private ResultActions performGet(

            String endpoint,

            String token

    ) throws Exception {

        return mockMvc.perform(

                get(endpoint)

                        .with(request -> {

                            request.setRemoteAddr(
                                    "127.0.0.1"
                            );

                            return request;
                        })

                        .header(
                                HttpHeaders.AUTHORIZATION,
                                "Bearer " + token
                        )
        );
    }


    // -------------------------------------------------
    // Token helpers
    // -------------------------------------------------

    private String issueCustomerToken(UUID identityId) {

        AccessToken token =
                tokenService.issueForCustomer(

                        new CustomerAuthenticationResult(

                                identityId,

                                false,

                                Instant.now()
                        )
                );

        return token.tokenValue();
    }


    private String issueStaffToken(UUID identityId) {

        AccessToken token =
                tokenService.issueForStaff(

                        new StaffAuthenticationResult(

                                identityId,

                                StaffAuthenticationStatus
                                        .PASSWORD_VERIFIED,

                                Instant.now()
                        )
                );

        return token.tokenValue();
    }


    // -------------------------------------------------
    // Customer fixture
    // -------------------------------------------------

    private UUID createCustomer(boolean assignCustomerRole) {

        UUID identityId = UUID.randomUUID();


        String mobileNumber =
                "+199" + "%012d".formatted(

                        ThreadLocalRandom.current()

                                .nextLong(
                                        1_000_000_000_000L
                                )
                );


        jdbcTemplate.update("""
                INSERT INTO auth_identities (

                    id,
                    identity_type,
                    mobile_number,
                    mobile_verified_at,
                    status,
                    created_at,
                    updated_at

                ) VALUES (

                    ?,
                    'CUSTOMER',
                    ?,
                    CURRENT_TIMESTAMP,
                    'ACTIVE',
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP
                )
                """,

                identityId,

                mobileNumber
        );


        createdIdentities.add(identityId);


        if (assignCustomerRole) {

            assignRole(identityId, "CUSTOMER");
        }


        return identityId;
    }


    // -------------------------------------------------
    // Staff fixture
    // -------------------------------------------------

    private UUID createStaff(String roleCode) {

        UUID identityId = UUID.randomUUID();


        String email =
                "jwt-" + identityId + "@example.test";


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

                email
        );


        createdIdentities.add(identityId);


        String encodedPassword =
                passwordService.encodeNewPassword(
                        "River@82"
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


        assignRole(identityId, roleCode);


        return identityId;
    }


    // -------------------------------------------------
    // Role assignment helper
    // -------------------------------------------------

    private void assignRole(

            UUID identityId,

            String roleCode
    ) {

        int inserted = jdbcTemplate.update("""
                INSERT INTO auth_identity_roles (

                    identity_id,
                    role_id,
                    identity_type,
                    role_scope,
                    assigned_at

                )

                SELECT

                    ?,
                    id,
                    identity_type,
                    role_scope,
                    CURRENT_TIMESTAMP

                FROM auth_roles

                WHERE code = ?

                  AND is_active = TRUE
                """,

                identityId,

                roleCode
        );


        assertEquals(1, inserted);
    }


    // -------------------------------------------------
    // Identity status helper
    // -------------------------------------------------

    private void disableIdentity(UUID identityId) {

        int updated = jdbcTemplate.update("""
                UPDATE auth_identities

                SET status = 'DISABLED',

                    updated_at = CURRENT_TIMESTAMP

                WHERE id = ?
                """,

                identityId
        );


        assertEquals(1, updated);
    }
}