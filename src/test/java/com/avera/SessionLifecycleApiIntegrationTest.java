package com.avera;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.jwt.JwtTokenService;

import com.avera.auth.internal.session.CreatedSession;
import com.avera.auth.internal.session.SessionCreationResult;
import com.avera.auth.internal.session.SessionCreationService;

import com.jayway.jsonpath.JsonPath;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.MvcResult;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "avera.auth.staff-login.http-enabled=true"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SessionLifecycleApiIntegrationTest {

    private static final String REFRESH_URL =
            "/api/v1/auth/refresh";

    private static final String LOGOUT_URL =
            "/api/v1/auth/logout";

    private static final String LOGOUT_ALL_URL =
            "/api/v1/auth/logout-all";

    private static final String SELECT_URL =
            "/api/v1/auth/staff/session/select";

    private static final String CANCEL_URL =
            "/api/v1/auth/staff/session/cancel";

    private static final String ME_URL =
            "/api/v1/auth/me";

    private static final long CREDENTIAL_VERSION = 2L;


    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SessionCreationService sessionCreationService;

    @Autowired
    private JwtTokenService tokenService;


    private final List<UUID> createdIdentities =
            new ArrayList<>();

    private boolean testDatabaseConfirmed;


    // ==================================================
    // Database safety
    // ==================================================

    @BeforeEach
    void setUp() {

        String database = jdbcTemplate.queryForObject(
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
                    DELETE FROM auth_refresh_tokens
                    WHERE session_id IN (
                        SELECT id
                        FROM auth_sessions
                        WHERE identity_id = ?
                    )
                    """,
                    identityId
            );

            jdbcTemplate.update("""
                    DELETE FROM auth_session_selection_challenges
                    WHERE identity_id = ?
                    """,
                    identityId
            );

            jdbcTemplate.update("""
                    DELETE FROM auth_sessions
                    WHERE identity_id = ?
                    """,
                    identityId
            );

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


    // ==================================================
    // 1. Customer refresh token rotation
    // ==================================================

    @Test
    void rotatesCustomerRefreshToken()
            throws Exception {

        CreatedSession session = createCustomerSession(
                createCustomer(),
                "Customer Phone"
        );

        String originalAccessToken =
                issueAccessToken(session);

        assertAuthenticated(originalAccessToken);

        MvcResult result = refresh(session.refreshToken())

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.sessionId")
                        .value(session.sessionId().toString()))

                .andExpect(jsonPath("$.accessToken")
                        .isNotEmpty())

                .andExpect(jsonPath("$.refreshToken")
                        .isNotEmpty())

                .andExpect(jsonPath("$.tokenType")
                        .value("Bearer"))

                .andExpect(jsonPath("$.expiresIn")
                        .isNumber())

                .andExpect(jsonPath("$.idleExpiresAt")
                        .exists())

                .andExpect(jsonPath("$.absoluteExpiresAt")
                        .exists())

                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL,
                        containsString("no-store")
                ))

                .andReturn();

        String newAccessToken =
                readString(result, "$.accessToken");

        String newRefreshToken =
                readString(result, "$.refreshToken");

        assertNotEquals(
                originalAccessToken,
                newAccessToken
        );

        assertNotEquals(
                session.refreshToken(),
                newRefreshToken
        );

        assertTrue(newRefreshToken.startsWith("avrt_"));

        assertAuthenticated(newAccessToken);

        assertEquals(
                1L,
                countActiveSessions(session.identityId())
        );

        assertEquals(
                1L,
                countRefreshTokens(
                        session.sessionId(),
                        "ACTIVE"
                )
        );

        assertEquals(
                1L,
                countRefreshTokens(
                        session.sessionId(),
                        "CONSUMED"
                )
        );
    }


    // ==================================================
    // 2. Staff refresh token rotation
    // ==================================================

    @Test
    void rotatesStaffRefreshToken()
            throws Exception {

        CreatedSession session = createStaffSession(
                createStaff(),
                "Staff Laptop"
        );

        MvcResult result = refresh(session.refreshToken())

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.sessionId")
                        .value(session.sessionId().toString()))

                .andExpect(jsonPath("$.tokenType")
                        .value("Bearer"))

                .andReturn();

        String accessToken =
                readString(result, "$.accessToken");

        String refreshToken =
                readString(result, "$.refreshToken");

        assertNotEquals(
                session.refreshToken(),
                refreshToken
        );

        assertAuthenticated(accessToken);

        assertEquals(
                1L,
                countActiveSessions(session.identityId())
        );
    }


    // ==================================================
    // 3. Sequential refresh rotation
    // ==================================================

    @Test
    void supportsSequentialRefreshRotation()
            throws Exception {

        CreatedSession session = createCustomerSession(
                createCustomer(),
                "Customer Phone"
        );

        String currentRefreshToken =
                session.refreshToken();

        for (int i = 0; i < 3; i++) {

            MvcResult result = refresh(currentRefreshToken)

                    .andExpect(status().isOk())

                    .andExpect(jsonPath("$.sessionId")
                            .value(
                                    session.sessionId().toString()
                            ))

                    .andReturn();

            String replacement =
                    readString(result, "$.refreshToken");

            assertNotEquals(
                    currentRefreshToken,
                    replacement
            );

            assertAuthenticated(
                    readString(result, "$.accessToken")
            );

            currentRefreshToken = replacement;
        }

        assertEquals(
                3L,
                countRefreshTokens(
                        session.sessionId(),
                        "CONSUMED"
                )
        );

        assertEquals(
                1L,
                countRefreshTokens(
                        session.sessionId(),
                        "ACTIVE"
                )
        );
    }


    // ==================================================
    // 4. Refresh reuse revokes entire session
    // ==================================================

    @Test
    void revokesSessionWhenConsumedRefreshTokenIsReused()
            throws Exception {

        CreatedSession session = createCustomerSession(
                createCustomer(),
                "Customer Phone"
        );

        String originalAccessToken =
                issueAccessToken(session);

        MvcResult result = refresh(session.refreshToken())

                .andExpect(status().isOk())

                .andReturn();

        String replacementAccessToken =
                readString(result, "$.accessToken");

        String replacementRefreshToken =
                readString(result, "$.refreshToken");

        assertAuthenticated(replacementAccessToken);

        refresh(session.refreshToken())

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_REFRESH_TOKEN"));

        assertEquals(
                "REVOKED",
                sessionStatus(session.sessionId())
        );

        assertEquals(
                "REFRESH_TOKEN_REUSE",
                revocationReason(session.sessionId())
        );

        assertEquals(
                0L,
                countRefreshTokens(
                        session.sessionId(),
                        "ACTIVE"
                )
        );

        assertRejected(originalAccessToken);

        assertRejected(replacementAccessToken);

        refresh(replacementRefreshToken)

                .andExpect(status().isUnauthorized());
    }


    // ==================================================
    // 5. Invalid refresh token
    // ==================================================

    @Test
    void rejectsMalformedRefreshToken()
            throws Exception {

        refresh("invalid-refresh-token")

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_REFRESH_TOKEN"))

                .andExpect(jsonPath("$.requestId")
                        .exists());
    }


    // ==================================================
    // 6. Unknown refresh token
    // ==================================================

    @Test
    void rejectsUnknownRefreshToken()
            throws Exception {

        String unknownToken =
                "avrt_" + "A".repeat(43);

        refresh(unknownToken)

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_REFRESH_TOKEN"));
    }


    // ==================================================
    // 7. Customer replacement invalidates old tokens
    // ==================================================

    @Test
    void rejectsPreviousCustomerSessionAfterReplacement()
            throws Exception {

        UUID identityId = createCustomer();

        CreatedSession firstSession =
                createCustomerSession(
                        identityId,
                        "Old Phone"
                );

        String firstAccessToken =
                issueAccessToken(firstSession);

        assertAuthenticated(firstAccessToken);

        CreatedSession secondSession =
                createCustomerSession(
                        identityId,
                        "New Phone"
                );

        String secondAccessToken =
                issueAccessToken(secondSession);

        assertNotEquals(
                firstSession.sessionId(),
                secondSession.sessionId()
        );

        assertRejected(firstAccessToken);

        refresh(firstSession.refreshToken())

                .andExpect(status().isUnauthorized());

        assertAuthenticated(secondAccessToken);

        refresh(secondSession.refreshToken())

                .andExpect(status().isOk());

        assertEquals(
                1L,
                countActiveSessions(identityId)
        );

        assertEquals(
                "SESSION_REPLACED",
                revocationReason(firstSession.sessionId())
        );
    }


    // ==================================================
    // 8. Customer logout
    // ==================================================

    @Test
    void logsOutCustomerAndInvalidatesBothTokens()
            throws Exception {

        CreatedSession session = createCustomerSession(
                createCustomer(),
                "Customer Phone"
        );

        String accessToken = issueAccessToken(session);

        assertAuthenticated(accessToken);

        authenticatedPost(LOGOUT_URL, accessToken)

                .andExpect(status().isNoContent())

                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL,
                        containsString("no-store")
                ));

        assertRejected(accessToken);

        refresh(session.refreshToken())

                .andExpect(status().isUnauthorized());

        assertEquals(
                "LOGOUT",
                revocationReason(session.sessionId())
        );

        assertEquals(
                0L,
                countActiveSessions(session.identityId())
        );

        assertEquals(
                0L,
                countRefreshTokens(
                        session.sessionId(),
                        "ACTIVE"
                )
        );
    }


    // ==================================================
    // 9. Staff current-device logout
    // ==================================================

    @Test
    void staffLogoutPreservesOtherSession()
            throws Exception {

        UUID identityId = createStaff();

        CreatedSession firstSession =
                createStaffSession(
                        identityId,
                        "Office Laptop"
                );

        CreatedSession secondSession =
                createStaffSession(
                        identityId,
                        "Mobile Phone"
                );

        String firstAccessToken =
                issueAccessToken(firstSession);

        String secondAccessToken =
                issueAccessToken(secondSession);

        authenticatedPost(
                LOGOUT_URL,
                firstAccessToken
        ).andExpect(status().isNoContent());

        assertRejected(firstAccessToken);

        assertAuthenticated(secondAccessToken);

        refresh(firstSession.refreshToken())

                .andExpect(status().isUnauthorized());

        refresh(secondSession.refreshToken())

                .andExpect(status().isOk());

        assertEquals(
                1L,
                countActiveSessions(identityId)
        );
    }


    // ==================================================
    // 10. Staff logout from all devices
    // ==================================================

    @Test
    void staffLogoutAllRevokesBothSessions()
            throws Exception {

        UUID identityId = createStaff();

        CreatedSession firstSession =
                createStaffSession(
                        identityId,
                        "Office Laptop"
                );

        CreatedSession secondSession =
                createStaffSession(
                        identityId,
                        "Mobile Phone"
                );

        String firstAccessToken =
                issueAccessToken(firstSession);

        String secondAccessToken =
                issueAccessToken(secondSession);

        authenticatedPost(
                LOGOUT_ALL_URL,
                firstAccessToken
        )

                .andExpect(status().isNoContent())

                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL,
                        containsString("no-store")
                ));

        assertRejected(firstAccessToken);

        assertRejected(secondAccessToken);

        refresh(firstSession.refreshToken())

                .andExpect(status().isUnauthorized());

        refresh(secondSession.refreshToken())

                .andExpect(status().isUnauthorized());

        assertEquals(
                0L,
                countActiveSessions(identityId)
        );

        assertEquals(
                "LOGOUT_ALL",
                revocationReason(firstSession.sessionId())
        );

        assertEquals(
                "LOGOUT_ALL",
                revocationReason(secondSession.sessionId())
        );
    }


    // ==================================================
    // 11. Customer cannot use staff logout-all
    // ==================================================

    @Test
    void rejectsCustomerLogoutAll()
            throws Exception {

        CreatedSession session = createCustomerSession(
                createCustomer(),
                "Customer Phone"
        );

        String accessToken =
                issueAccessToken(session);

        authenticatedPost(
                LOGOUT_ALL_URL,
                accessToken
        ).andExpect(status().isForbidden());

        assertAuthenticated(accessToken);

        assertEquals(
                1L,
                countActiveSessions(session.identityId())
        );
    }


    // ==================================================
    // 12. Anonymous logout
    // ==================================================

    @Test
    void rejectsAnonymousLogout()
            throws Exception {

        mockMvc.perform(post(LOGOUT_URL))

                .andExpect(status().isUnauthorized());
    }


    // ==================================================
    // 13. Anonymous logout-all
    // ==================================================

    @Test
    void rejectsAnonymousLogoutAll()
            throws Exception {

        mockMvc.perform(post(LOGOUT_ALL_URL))

                .andExpect(status().isUnauthorized());
    }


    // ==================================================
    // 14. Staff session selection
    // ==================================================

    @Test
    void replacesSelectedStaffSession()
            throws Exception {

        StaffSelectionFixture fixture =
                createStaffSelectionFixture();

        String firstAccessToken =
                issueAccessToken(fixture.firstSession());

        String secondAccessToken =
                issueAccessToken(fixture.secondSession());

        MvcResult result = selectSession(
                fixture.selectionToken(),
                fixture.firstSession().sessionId()
        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("PASSWORD_VERIFIED"))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(true))

                .andExpect(jsonPath("$.accessToken")
                        .isNotEmpty())

                .andExpect(jsonPath("$.refreshToken")
                        .isNotEmpty())

                .andExpect(jsonPath("$.sessionManagementToken")
                        .doesNotExist())

                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL,
                        containsString("no-store")
                ))

                .andReturn();

        String newAccessToken =
                readString(result, "$.accessToken");

        String newRefreshToken =
                readString(result, "$.refreshToken");

        UUID newSessionId = UUID.fromString(
                readString(result, "$.sessionId")
        );

        assertNotEquals(
                fixture.firstSession().sessionId(),
                newSessionId
        );

        assertNotEquals(
                fixture.secondSession().sessionId(),
                newSessionId
        );

        assertRejected(firstAccessToken);

        assertAuthenticated(secondAccessToken);

        assertAuthenticated(newAccessToken);

        refresh(fixture.firstSession().refreshToken())

                .andExpect(status().isUnauthorized());

        refresh(newRefreshToken)

                .andExpect(status().isOk());

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );

        assertEquals(
                "SESSION_REPLACED",
                revocationReason(
                        fixture.firstSession().sessionId()
                )
        );
    }


    // ==================================================
    // 15. Selection token cannot be reused
    // ==================================================

    @Test
    void rejectsConsumedSessionSelectionToken()
            throws Exception {

        StaffSelectionFixture fixture =
                createStaffSelectionFixture();

        selectSession(
                fixture.selectionToken(),
                fixture.firstSession().sessionId()
        ).andExpect(status().isOk());

        selectSession(
                fixture.selectionToken(),
                fixture.secondSession().sessionId()
        )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value(
                                "INVALID_SESSION_SELECTION_TOKEN"
                        ));

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );
    }


    // ==================================================
    // 16. Cancel staff session selection
    // ==================================================

    @Test
    void cancelsSelectionWithoutRevokingExistingSessions()
            throws Exception {

        StaffSelectionFixture fixture =
                createStaffSelectionFixture();

        String firstAccessToken =
                issueAccessToken(fixture.firstSession());

        String secondAccessToken =
                issueAccessToken(fixture.secondSession());

        cancelSelection(fixture.selectionToken())

                .andExpect(status().isNoContent())

                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL,
                        containsString("no-store")
                ));

        assertAuthenticated(firstAccessToken);

        assertAuthenticated(secondAccessToken);

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );

        selectSession(
                fixture.selectionToken(),
                fixture.firstSession().sessionId()
        ).andExpect(status().isUnauthorized());
    }


    // ==================================================
    // 17. Reject selection of another identity's session
    // ==================================================

    @Test
    void rejectsSelectionOfAnotherStaffMembersSession()
            throws Exception {

        StaffSelectionFixture fixture =
                createStaffSelectionFixture();

        CreatedSession foreignSession =
                createStaffSession(
                        createStaff(),
                        "Another Staff Laptop"
                );

        selectSession(
                fixture.selectionToken(),
                foreignSession.sessionId()
        )

                .andExpect(status().isConflict())

                .andExpect(jsonPath("$.code")
                        .value("SESSION_SELECTION_UNAVAILABLE"));

        assertAuthenticated(
                issueAccessToken(foreignSession)
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );

        // Invalid selection must not consume the challenge.

        selectSession(
                fixture.selectionToken(),
                fixture.firstSession().sessionId()
        ).andExpect(status().isOk());
    }


    // ==================================================
    // 18. Logout-all invalidates selection challenge
    // ==================================================

    @Test
    void logoutAllInvalidatesPendingSelectionChallenge()
            throws Exception {

        StaffSelectionFixture fixture =
                createStaffSelectionFixture();

        String accessToken =
                issueAccessToken(fixture.firstSession());

        authenticatedPost(
                LOGOUT_ALL_URL,
                accessToken
        ).andExpect(status().isNoContent());

        selectSession(
                fixture.selectionToken(),
                fixture.firstSession().sessionId()
        )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_SESSION_SELECTION_TOKEN"));

        assertEquals(
                0L,
                countActiveSessions(fixture.identityId())
        );
    }


    // ==================================================
    // 19. Staff refresh reuse preserves other session
    // ==================================================

    @Test
    void staffRefreshReuseDoesNotRevokeOtherSession()
            throws Exception {

        UUID identityId = createStaff();

        CreatedSession firstSession =
                createStaffSession(
                        identityId,
                        "Office Laptop"
                );

        CreatedSession secondSession =
                createStaffSession(
                        identityId,
                        "Mobile Phone"
                );

        String firstAccessToken =
                issueAccessToken(firstSession);

        String secondAccessToken =
                issueAccessToken(secondSession);

        refresh(firstSession.refreshToken())

                .andExpect(status().isOk());

        refresh(firstSession.refreshToken())

                .andExpect(status().isUnauthorized());

        assertRejected(firstAccessToken);

        assertAuthenticated(secondAccessToken);

        refresh(secondSession.refreshToken())

                .andExpect(status().isOk());

        assertEquals(
                1L,
                countActiveSessions(identityId)
        );
    }


    // ==================================================
    // 20. Reject non-loopback refresh requests
    // ==================================================

    @Test
    void rejectsNonLoopbackRefreshRequest()
            throws Exception {

        CreatedSession session = createCustomerSession(
                createCustomer(),
                "Customer Phone"
        );

        mockMvc.perform(
                        post(REFRESH_URL)

                                .with(request -> {
                                    request.setRemoteAddr(
                                            "203.0.113.10"
                                    );
                                    return request;
                                })

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "refreshToken": "%s"
                                        }
                                        """.formatted(
                                        session.refreshToken()
                                ))
                )

                .andExpect(status().isForbidden());

        // Rejected request must not consume the token.

        refresh(session.refreshToken())

                .andExpect(status().isOk());
    }


    // ==================================================
    // HTTP helpers
    // ==================================================

    private ResultActions refresh(String refreshToken)
            throws Exception {

        return mockMvc.perform(
                post(REFRESH_URL)

                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })

                        .contentType(MediaType.APPLICATION_JSON)

                        .content("""
                                {
                                    "refreshToken": "%s"
                                }
                                """.formatted(refreshToken))
        );
    }


    private ResultActions authenticatedPost(
            String url,
            String accessToken
    ) throws Exception {

        return mockMvc.perform(
                post(url)

                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })

                        .header(
                                HttpHeaders.AUTHORIZATION,
                                "Bearer " + accessToken
                        )
        );
    }


    private ResultActions selectSession(
            String selectionToken,
            UUID selectedSessionId
    ) throws Exception {

        return mockMvc.perform(
                post(SELECT_URL)

                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })

                        .contentType(MediaType.APPLICATION_JSON)

                        .content("""
                                {
                                    "sessionManagementToken": "%s",
                                    "selectedSessionId": "%s"
                                }
                                """.formatted(
                                selectionToken,
                                selectedSessionId
                        ))
        );
    }


    private ResultActions cancelSelection(
            String selectionToken
    ) throws Exception {

        return mockMvc.perform(
                post(CANCEL_URL)

                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })

                        .contentType(MediaType.APPLICATION_JSON)

                        .content("""
                                {
                                    "sessionManagementToken": "%s"
                                }
                                """.formatted(selectionToken))
        );
    }


    private void assertAuthenticated(String accessToken)
            throws Exception {

        mockMvc.perform(
                        get(ME_URL)

                                .with(request -> {
                                    request.setRemoteAddr(
                                            "127.0.0.1"
                                    );
                                    return request;
                                })

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + accessToken
                                )
                )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.sessionId")
                        .exists())

                .andExpect(result ->
                        assertNull(
                                result.getRequest()
                                        .getSession(false)
                        )
                );
    }


    private void assertRejected(String accessToken)
            throws Exception {

        mockMvc.perform(
                        get(ME_URL)

                                .with(request -> {
                                    request.setRemoteAddr(
                                            "127.0.0.1"
                                    );
                                    return request;
                                })

                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + accessToken
                                )
                )

                .andExpect(status().isUnauthorized());
    }


    private String readString(
            MvcResult result,
            String path
    ) throws Exception {

        String value = JsonPath.read(
                result.getResponse().getContentAsString(),
                path
        );

        assertNotNull(value);

        assertFalse(value.isBlank());

        return value;
    }


    // ==================================================
    // Identity fixtures
    // ==================================================

    private UUID createCustomer() {

        UUID identityId = UUID.randomUUID();

        String mobileNumber =
                "+199" + "%012d".formatted(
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

        createdIdentities.add(identityId);

        return identityId;
    }


    private UUID createStaff() {

        UUID identityId = UUID.randomUUID();

        String email =
                "session-test-"
                        + identityId
                        + "@example.test";

        jdbcTemplate.update("""
                INSERT INTO auth_identities (
                    id,
                    identity_type,
                    email,
                    status,
                    created_at,
                    updated_at
                )
                VALUES (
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

        jdbcTemplate.update("""
                INSERT INTO auth_password_credentials (
                    identity_id,
                    identity_type,
                    password_hash,
                    must_change_password,
                    credential_version,
                    password_changed_at,
                    created_at
                )
                VALUES (
                    ?,
                    'STAFF',
                    'test-only-unused-password-hash',
                    FALSE,
                    ?,
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP
                )
                """,
                identityId,
                CREDENTIAL_VERSION
        );

        return identityId;
    }


    // ==================================================
    // Session fixtures
    // ==================================================

    private CreatedSession createCustomerSession(
            UUID identityId,
            String deviceName
    ) {

        SessionCreationResult result =
                sessionCreationService.createCustomerSession(
                        identityId,
                        deviceName
                );

        assertTrue(result.isSessionCreated());

        assertNotNull(result.session());

        return result.session();
    }


    private CreatedSession createStaffSession(
            UUID identityId,
            String deviceName
    ) {

        SessionCreationResult result =
                sessionCreationService.createStaffSession(
                        identityId,
                        CREDENTIAL_VERSION,
                        deviceName
                );

        assertTrue(result.isSessionCreated());

        assertNotNull(result.session());

        return result.session();
    }


    private StaffSelectionFixture
    createStaffSelectionFixture() {

        UUID identityId = createStaff();

        CreatedSession firstSession =
                createStaffSession(
                        identityId,
                        "Office Laptop"
                );

        CreatedSession secondSession =
                createStaffSession(
                        identityId,
                        "Mobile Phone"
                );

        SessionCreationResult thirdLogin =
                sessionCreationService.createStaffSession(
                        identityId,
                        CREDENTIAL_VERSION,
                        "Third Device"
                );

        assertTrue(thirdLogin.isSessionLimitReached());

        assertNull(thirdLogin.session());

        assertNotNull(thirdLogin.selectionChallenge());

        assertEquals(
                2,
                thirdLogin.activeSessions().size()
        );

        return new StaffSelectionFixture(
                identityId,
                firstSession,
                secondSession,
                thirdLogin.selectionChallenge()
                        .sessionManagementToken()
        );
    }


    private String issueAccessToken(
            CreatedSession session
    ) {

        AccessToken token =
                tokenService.issueForSession(
                        session.identityId(),
                        session.identityType(),
                        session.sessionId(),
                        session.idleExpiresAt(),
                        session.absoluteExpiresAt()
                );

        return token.tokenValue();
    }


    // ==================================================
    // Database assertions
    // ==================================================

    private long countActiveSessions(UUID identityId) {

        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM auth_sessions
                WHERE identity_id = ?
                  AND status = 'ACTIVE'
                """,
                Long.class,
                identityId
        );

        assertNotNull(count);

        return count;
    }


    private long countRefreshTokens(
            UUID sessionId,
            String status
    ) {

        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM auth_refresh_tokens
                WHERE session_id = ?
                  AND status = ?
                """,
                Long.class,
                sessionId,
                status
        );

        assertNotNull(count);

        return count;
    }


    private String sessionStatus(UUID sessionId) {

        return jdbcTemplate.queryForObject("""
                SELECT status
                FROM auth_sessions
                WHERE id = ?
                """,
                String.class,
                sessionId
        );
    }


    private String revocationReason(UUID sessionId) {

        return jdbcTemplate.queryForObject("""
                SELECT revocation_reason
                FROM auth_sessions
                WHERE id = ?
                """,
                String.class,
                sessionId
        );
    }


    private record StaffSelectionFixture(
            UUID identityId,
            CreatedSession firstSession,
            CreatedSession secondSession,
            String selectionToken
    ) {

        @Override
        public String toString() {

            return "StaffSelectionFixture["

                    + "identityId=" + identityId

                    + ", firstSessionId="
                    + firstSession.sessionId()

                    + ", secondSessionId="
                    + secondSession.sessionId()

                    + ", selectionToken=[REDACTED]]";
        }
    }
}