package com.avera;

import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.api.AccessToken;
import com.avera.auth.internal.jwt.JwtTokenService;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.session.CreatedSession;
import com.avera.auth.internal.session.SessionCreationService;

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

import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtSecurityIntegrationTest {

    private static final String PING_URL =
            "/api/v1/ping";

    private static final String DENIED_URL =
            "/api/v1/auth/staff/accounts";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private JwtTokenService tokenService;

    private UUID customerIdentityId;

    @Autowired
    private SessionCreationService sessionCreationService;

    private CreatedSession customerSession;


    @BeforeEach
    void setUp() {

        // Ensure that test fixtures never modify
        // the development or production database.

        String database = jdbcTemplate.queryForObject(
                "SELECT current_database()",
                String.class
        );

        assertEquals("avera_test", database);


        UUID identityId = UUID.randomUUID();

        String mobileNumber = "+199" + "%012d".formatted(
                ThreadLocalRandom.current()
                        .nextLong(1_000_000_000_000L)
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
                identityId,
                mobileNumber
        );

        customerIdentityId = identityId;
        customerSession =
                sessionCreationService.createCustomerSession(
                        customerIdentityId,
                        "JWT security test device"
                ).session();

        assertNotNull(customerSession);
    }


    @AfterEach
    void cleanUp() {

        if (customerIdentityId == null) {
            return;
        }

        jdbcTemplate.update("""
            DELETE FROM auth_refresh_tokens
            WHERE session_id IN (
                SELECT id
                FROM auth_sessions
                WHERE identity_id = ?
            )
            """,
                customerIdentityId
        );

        jdbcTemplate.update("""
            DELETE FROM auth_session_selection_challenges
            WHERE identity_id = ?
            """,
                customerIdentityId
        );

        jdbcTemplate.update("""
            DELETE FROM auth_sessions
            WHERE identity_id = ?
            """,
                customerIdentityId
        );

        jdbcTemplate.update("""
            DELETE FROM auth_identities
            WHERE id = ?
              AND identity_type = 'CUSTOMER'
            """,
                customerIdentityId
        );
    }


    private AccessToken issueCustomerToken(UUID identityId) {

        return tokenService.issueForSession(
                identityId,
                IdentityType.CUSTOMER,
                customerSession.sessionId(),
                customerSession.idleExpiresAt(),
                customerSession.absoluteExpiresAt()
        );
    }


    private String validBearerHeader() {

        return "Bearer " + issueCustomerToken(
                customerIdentityId
        ).tokenValue();
    }


    // 1. Public endpoint remains accessible.

    @Test
    void permitsPublicEndpointWithoutToken()
            throws Exception {

        mockMvc.perform(
                        get(PING_URL)
                )

                .andExpect(status().isOk());
    }


    // 2. Accept a valid signed JWT.

    @Test
    void acceptsValidBearerToken()
            throws Exception {

        mockMvc.perform(

                        get(PING_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        validBearerHeader()
                                )
                )

                .andExpect(status().isOk());
    }


    // 3. Reject malformed JWT.

    @Test
    void rejectsMalformedBearerToken()
            throws Exception {

        mockMvc.perform(

                        get(PING_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer invalid.jwt.token"
                                )
                )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.requestId").exists());
    }


    // 4. Default-deny rule rejects anonymous requests.

    @Test
    void rejectsAnonymousAccessToDeniedEndpoint()
            throws Exception {

        mockMvc.perform(
                        get(DENIED_URL)
                )

                .andExpect(status().isUnauthorized());
    }


    // 5. Authentication does not override authorization.

    @Test
    void rejectsAuthenticatedAccessToDeniedEndpoint()
            throws Exception {

        mockMvc.perform(

                        get(DENIED_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        validBearerHeader()
                                )
                )

                .andExpect(status().isForbidden());
    }


    // 6. Valid signature is insufficient if identity is absent.

    @Test
    void rejectsTokenForNonexistentIdentity()
            throws Exception {

        AccessToken token = issueCustomerToken(
                UUID.randomUUID()
        );


        mockMvc.perform(

                        get(PING_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + token.tokenValue()
                                )
                )

                .andExpect(status().isUnauthorized());
    }


    // 7. Reject previously issued token for disabled identity.

    @Test
    void rejectsTokenAfterIdentityIsDisabled()
            throws Exception {

        String bearerHeader = validBearerHeader();


        mockMvc.perform(

                        get(PING_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        bearerHeader
                                )
                )

                .andExpect(status().isOk());


        jdbcTemplate.update("""
                UPDATE auth_identities
                SET status = 'DISABLED',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                customerIdentityId
        );


        mockMvc.perform(

                        get(PING_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        bearerHeader
                                )
                )

                .andExpect(status().isUnauthorized());
    }


    // 8. Authentication must not create an HTTP session.

    @Test
    void remainsStatelessAfterBearerAuthentication()
            throws Exception {

        mockMvc.perform(

                        get(PING_URL)

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        validBearerHeader()
                                )
                )

                .andExpect(status().isOk())

                .andExpect(result ->

                        assertNull(
                                result.getRequest()
                                        .getSession(false)
                        )
                );


        mockMvc.perform(
                        get(DENIED_URL)
                )

                .andExpect(status().isUnauthorized());
    }


    @Test
    void rejectsTokenForNonexistentSession()
            throws Exception {

        Instant now = Instant.now();

        AccessToken token =
                tokenService.issueForSession(
                        customerIdentityId,
                        IdentityType.CUSTOMER,
                        UUID.randomUUID(),
                        now.plusSeconds(3600),
                        now.plusSeconds(86400)
                );

        mockMvc.perform(
                        get(PING_URL)
                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + token.tokenValue()
                                )
                )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.requestId")
                        .exists());
    }


    @Test
    void rejectsTokenAfterSessionRevocation()
            throws Exception {

        String bearerHeader = validBearerHeader();

        mockMvc.perform(
                        get(PING_URL)
                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        bearerHeader
                                )
                )
                .andExpect(status().isOk());

        int updated = jdbcTemplate.update("""
            UPDATE auth_sessions
            SET status = 'REVOKED',
                revoked_at = CURRENT_TIMESTAMP,
                revocation_reason = 'LOGOUT',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
              AND identity_id = ?
              AND status = 'ACTIVE'
            """,
                customerSession.sessionId(),
                customerIdentityId
        );

        assertEquals(1, updated);

        mockMvc.perform(
                        get(PING_URL)
                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        bearerHeader
                                )
                )

                .andExpect(status().isUnauthorized());
    }


}