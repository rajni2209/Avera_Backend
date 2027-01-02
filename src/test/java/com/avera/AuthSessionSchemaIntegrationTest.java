package com.avera;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import org.springframework.dao.DataIntegrityViolationException;

import org.springframework.jdbc.core.JdbcTemplate;

import org.springframework.test.context.ActiveProfiles;

import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class AuthSessionSchemaIntegrationTest {

    private static final SecureRandom SECURE_RANDOM =
            new SecureRandom();


    @Autowired
    private JdbcTemplate jdbcTemplate;


    @BeforeEach
    void verifyTestDatabase() {

        String database = jdbcTemplate.queryForObject(

                "SELECT current_database()",

                String.class
        );

        assertEquals("avera_test", database);
    }


    // ========================================================
    // SCHEMA TESTS
    // ========================================================

    @Test
    void createsAllSessionTables() {

        Integer count = jdbcTemplate.queryForObject(

                """
                SELECT COUNT(*)
                FROM information_schema.tables
                WHERE table_schema = 'public'
                AND table_name IN (
                    'auth_sessions',
                    'auth_refresh_tokens',
                    'auth_session_selection_challenges'
                )
                """,

                Integer.class
        );

        assertEquals(3, count);
    }


    @Test
    void initializesCredentialVersion() {

        UUID identityId = createStaff();

        Long version = jdbcTemplate.queryForObject(

                """
                SELECT credential_version
                FROM auth_password_credentials
                WHERE identity_id = ?
                """,

                Long.class,

                identityId
        );

        assertEquals(1L, version);
    }


    @Test
    void rejectsInvalidCredentialVersion() {

        UUID identityId = createStaff();

        assertThrows(

                DataIntegrityViolationException.class,

                () -> jdbcTemplate.update(

                        """
                        UPDATE auth_password_credentials
                        SET credential_version = 0
                        WHERE identity_id = ?
                        """,

                        identityId
                )
        );
    }


    // ========================================================
    // CUSTOMER SESSION TESTS
    // ========================================================

    @Test
    void allowsCustomerSessionInSlotOne() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        assertNotNull(sessionId);

        assertEquals(1, countActiveSessions(identityId));
    }


    @Test
    void rejectsCustomerSessionInSlotTwo() {

        UUID identityId = createCustomer();

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createSession(
                        identityId,
                        "CUSTOMER",
                        2
                )
        );
    }


    @Test
    void rejectsSecondActiveCustomerSession() {

        UUID identityId = createCustomer();

        createSession(identityId, "CUSTOMER", 1);

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createSession(
                        identityId,
                        "CUSTOMER",
                        1
                )
        );
    }


    @Test
    void allowsCustomerSessionReplacementAfterRevocation() {

        UUID identityId = createCustomer();

        UUID previousSession = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        revokeSession(previousSession);

        UUID replacementSession = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        assertNotEquals(

                previousSession,

                replacementSession
        );

        assertEquals(1, countActiveSessions(identityId));
    }


    // ========================================================
    // STAFF SESSION TESTS
    // ========================================================

    @Test
    void allowsTwoActiveStaffSessions() {

        UUID identityId = createStaff();

        createSession(identityId, "STAFF", 1);

        createSession(identityId, "STAFF", 2);

        assertEquals(2, countActiveSessions(identityId));
    }


    @Test
    void rejectsThirdStaffSessionSlot() {

        UUID identityId = createStaff();

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createSession(
                        identityId,
                        "STAFF",
                        3
                )
        );
    }


    @Test
    void rejectsDuplicateActiveStaffSlot() {

        UUID identityId = createStaff();

        createSession(identityId, "STAFF", 1);

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createSession(
                        identityId,
                        "STAFF",
                        1
                )
        );
    }


    @Test
    void allowsStaffSessionReplacement() {

        UUID identityId = createStaff();

        UUID firstSession = createSession(

                identityId,

                "STAFF",

                1
        );

        createSession(identityId, "STAFF", 2);

        revokeSession(firstSession);

        createSession(identityId, "STAFF", 1);

        assertEquals(2, countActiveSessions(identityId));
    }


    @Test
    void rejectsMismatchedSessionIdentityType() {

        UUID identityId = createCustomer();

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createSession(
                        identityId,
                        "STAFF",
                        1
                )
        );
    }


    @Test
    void rejectsIdleExpiryBeyondAbsoluteExpiry() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        assertThrows(

                DataIntegrityViolationException.class,

                () -> jdbcTemplate.update(

                        """
                        UPDATE auth_sessions
                        SET idle_expires_at =
                            absolute_expires_at + INTERVAL '1 day'
                        WHERE id = ?
                        """,

                        sessionId
                )
        );
    }


    @Test
    void rejectsRevokedSessionWithoutRevocationMetadata() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        assertThrows(

                DataIntegrityViolationException.class,

                () -> jdbcTemplate.update(

                        """
                        UPDATE auth_sessions
                        SET status = 'REVOKED'
                        WHERE id = ?
                        """,

                        sessionId
                )
        );
    }


    // ========================================================
    // REFRESH TOKEN TESTS
    // ========================================================

    @Test
    void allowsActiveRefreshToken() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        UUID tokenId = createRefreshToken(

                sessionId,

                randomHash()
        );

        assertNotNull(tokenId);
    }


    @Test
    void rejectsSecondActiveRefreshTokenForSameSession() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        createRefreshToken(sessionId, randomHash());

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createRefreshToken(
                        sessionId,
                        randomHash()
                )
        );
    }


    @Test
    void rejectsInvalidRefreshTokenHashLength() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createRefreshToken(
                        sessionId,
                        new byte[16]
                )
        );
    }


    @Test
    void rejectsDuplicateRefreshTokenHash() {

        UUID identityId = createStaff();

        UUID firstSession = createSession(

                identityId,

                "STAFF",

                1
        );

        UUID secondSession = createSession(

                identityId,

                "STAFF",

                2
        );

        byte[] hash = randomHash();

        createRefreshToken(firstSession, hash);

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createRefreshToken(
                        secondSession,
                        hash
                )
        );
    }


    @Test
    void supportsAtomicRefreshTokenRotation() {

        UUID identityId = createCustomer();

        UUID sessionId = createSession(

                identityId,

                "CUSTOMER",

                1
        );

        UUID originalToken = createRefreshToken(

                sessionId,

                randomHash()
        );

        UUID replacementToken = UUID.randomUUID();


        jdbcTemplate.update(

                """
                UPDATE auth_refresh_tokens
                SET status = 'CONSUMED',
                    consumed_at = CURRENT_TIMESTAMP,
                    replaced_by_token_id = ?
                WHERE id = ?
                """,

                replacementToken,

                originalToken
        );


        insertRefreshToken(

                replacementToken,

                sessionId,

                randomHash()
        );


        // Force deferred foreign key validation before rollback.

        jdbcTemplate.execute(

                "SET CONSTRAINTS ALL IMMEDIATE"
        );


        Integer activeTokens = jdbcTemplate.queryForObject(

                """
                SELECT COUNT(*)
                FROM auth_refresh_tokens
                WHERE session_id = ?
                AND status = 'ACTIVE'
                """,

                Integer.class,

                sessionId
        );

        assertEquals(1, activeTokens);


        String originalStatus = jdbcTemplate.queryForObject(

                """
                SELECT status
                FROM auth_refresh_tokens
                WHERE id = ?
                """,

                String.class,

                originalToken
        );

        assertEquals("CONSUMED", originalStatus);
    }


    @Test
    void rejectsCrossSessionRefreshTokenReplacement() {

        UUID identityId = createStaff();

        UUID firstSession = createSession(

                identityId,

                "STAFF",

                1
        );

        UUID secondSession = createSession(

                identityId,

                "STAFF",

                2
        );

        UUID firstToken = createRefreshToken(

                firstSession,

                randomHash()
        );

        UUID secondToken = createRefreshToken(

                secondSession,

                randomHash()
        );


        jdbcTemplate.execute(

                "SET CONSTRAINTS ALL IMMEDIATE"
        );


        assertThrows(

                DataIntegrityViolationException.class,

                () -> jdbcTemplate.update(

                        """
                        UPDATE auth_refresh_tokens
                        SET status = 'CONSUMED',
                            consumed_at = CURRENT_TIMESTAMP,
                            replaced_by_token_id = ?
                        WHERE id = ?
                        """,

                        secondToken,

                        firstToken
                )
        );
    }


    // ========================================================
    // SESSION SELECTION CHALLENGE TESTS
    // ========================================================

    @Test
    void allowsStaffSessionSelectionChallenge() {

        UUID identityId = createStaff();

        UUID challengeId = createChallenge(

                identityId,

                randomHash()
        );

        assertNotNull(challengeId);
    }


    @Test
    void rejectsCustomerSessionSelectionChallenge() {

        UUID identityId = createCustomer();

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createChallenge(
                        identityId,
                        randomHash()
                )
        );
    }


    @Test
    void rejectsDuplicateActiveStaffChallenge() {

        UUID identityId = createStaff();

        createChallenge(identityId, randomHash());

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createChallenge(
                        identityId,
                        randomHash()
                )
        );
    }


    @Test
    void rejectsInvalidChallengeHashLength() {

        UUID identityId = createStaff();

        assertThrows(

                DataIntegrityViolationException.class,

                () -> createChallenge(
                        identityId,
                        new byte[16]
                )
        );
    }


    @Test
    void allowsNewChallengeAfterPreviousChallengeIsRevoked() {

        UUID identityId = createStaff();

        UUID previousChallenge = createChallenge(

                identityId,

                randomHash()
        );


        jdbcTemplate.update(

                """
                UPDATE auth_session_selection_challenges
                SET status = 'REVOKED',
                    revoked_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,

                previousChallenge
        );


        UUID replacementChallenge = createChallenge(

                identityId,

                randomHash()
        );

        assertNotEquals(

                previousChallenge,

                replacementChallenge
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private UUID createCustomer() {

        UUID identityId = UUID.randomUUID();

        String mobileNumber = "+199" + "%012d".formatted(

                ThreadLocalRandom.current()
                        .nextLong(1_000_000_000_000L)
        );


        jdbcTemplate.update(

                """
                INSERT INTO auth_identities (
                    id,
                    identity_type,
                    mobile_number,
                    mobile_verified_at,
                    status
                )
                VALUES (
                    ?,
                    'CUSTOMER',
                    ?,
                    CURRENT_TIMESTAMP,
                    'ACTIVE'
                )
                """,

                identityId,

                mobileNumber
        );

        return identityId;
    }


    private UUID createStaff() {

        UUID identityId = UUID.randomUUID();

        String email =

                "session-" + identityId + "@example.test";


        jdbcTemplate.update(

                """
                INSERT INTO auth_identities (
                    id,
                    identity_type,
                    email,
                    status
                )
                VALUES (
                    ?,
                    'STAFF',
                    ?,
                    'ACTIVE'
                )
                """,

                identityId,

                email
        );


        jdbcTemplate.update(

                """
                INSERT INTO auth_password_credentials (
                    identity_id,
                    identity_type,
                    password_hash,
                    must_change_password,
                    password_changed_at
                )
                VALUES (
                    ?,
                    'STAFF',
                    'schema-test-placeholder-hash',
                    FALSE,
                    CURRENT_TIMESTAMP
                )
                """,

                identityId
        );

        return identityId;
    }


    private UUID createSession(

            UUID identityId,

            String identityType,

            int slot
    ) {

        UUID sessionId = UUID.randomUUID();


        jdbcTemplate.update(

                """
                INSERT INTO auth_sessions (
                    id,
                    identity_id,
                    identity_type,
                    session_slot,
                    status,
                    device_name,
                    created_at,
                    last_refreshed_at,
                    idle_expires_at,
                    absolute_expires_at,
                    updated_at
                )
                VALUES (
                    ?,
                    ?,
                    ?,
                    ?,
                    'ACTIVE',
                    'Schema Test Device',
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP + INTERVAL '1 hour',
                    CURRENT_TIMESTAMP + INTERVAL '1 day',
                    CURRENT_TIMESTAMP
                )
                """,

                sessionId,

                identityId,

                identityType,

                slot
        );

        return sessionId;
    }


    private void revokeSession(UUID sessionId) {

        jdbcTemplate.update(

                """
                UPDATE auth_sessions
                SET status = 'REVOKED',
                    revoked_at = CURRENT_TIMESTAMP,
                    revocation_reason = 'SESSION_REPLACED',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,

                sessionId
        );
    }


    private int countActiveSessions(UUID identityId) {

        Integer count = jdbcTemplate.queryForObject(

                """
                SELECT COUNT(*)
                FROM auth_sessions
                WHERE identity_id = ?
                AND status = 'ACTIVE'
                """,

                Integer.class,

                identityId
        );

        assertNotNull(count);

        return count;
    }


    private UUID createRefreshToken(

            UUID sessionId,

            byte[] hash
    ) {

        UUID tokenId = UUID.randomUUID();

        insertRefreshToken(

                tokenId,

                sessionId,

                hash
        );

        return tokenId;
    }


    private void insertRefreshToken(

            UUID tokenId,

            UUID sessionId,

            byte[] hash
    ) {

        jdbcTemplate.update(

                """
                INSERT INTO auth_refresh_tokens (
                    id,
                    session_id,
                    token_hash,
                    status,
                    issued_at,
                    expires_at
                )
                VALUES (
                    ?,
                    ?,
                    ?,
                    'ACTIVE',
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP + INTERVAL '1 hour'
                )
                """,

                tokenId,

                sessionId,

                hash
        );
    }


    private UUID createChallenge(

            UUID identityId,

            byte[] hash
    ) {

        UUID challengeId = UUID.randomUUID();


        jdbcTemplate.update(

                """
                INSERT INTO auth_session_selection_challenges (
                    id,
                    identity_id,
                    identity_type,
                    token_hash,
                    status,
                    credential_version,
                    device_name,
                    created_at,
                    expires_at
                )
                VALUES (
                    ?,
                    ?,
                    'STAFF',
                    ?,
                    'ACTIVE',
                    1,
                    'Schema Test Device',
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP + INTERVAL '5 minutes'
                )
                """,

                challengeId,

                identityId,

                hash
        );

        return challengeId;
    }


    private byte[] randomHash() {

        byte[] hash = new byte[32];

        SECURE_RANDOM.nextBytes(hash);

        return hash;
    }
}