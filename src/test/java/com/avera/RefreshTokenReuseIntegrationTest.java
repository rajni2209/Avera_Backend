package com.avera;

import com.avera.auth.internal.entity.*;
import com.avera.auth.internal.repository.*;
import com.avera.auth.internal.session.*;

import com.avera.common.api.AveraException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
class RefreshTokenReuseIntegrationTest {

    @Autowired
    private SessionCreationService creationService;

    @Autowired
    private RefreshTokenRotationService rotationService;

    @Autowired
    private SessionTokenService tokenService;

    @Autowired
    private AuthIdentityRepository identityRepository;

    @Autowired
    private PasswordCredentialRepository credentialRepository;

    @Autowired
    private AuthSessionRepository sessionRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private TransactionTemplate transactionTemplate;

    private final List<UUID> createdIdentities =
            new ArrayList<>();

    private boolean testDatabaseConfirmed;


    @BeforeEach
    void setUp() {

        assertEquals(
                "avera_test",
                jdbcTemplate.queryForObject(
                        "SELECT current_database()",
                        String.class
                )
        );

        testDatabaseConfirmed = true;

        transactionTemplate =
                new TransactionTemplate(transactionManager);
    }


    @AfterEach
    void cleanUp() {

        if (!testDatabaseConfirmed) {

            return;
        }

        transactionTemplate.executeWithoutResult(status -> {

            for (UUID identityId : createdIdentities) {

                jdbcTemplate.update(
                        """
                        DELETE FROM auth_refresh_tokens
                        WHERE session_id IN (
                            SELECT id
                            FROM auth_sessions
                            WHERE identity_id = ?
                        )
                        """,
                        identityId
                );

                jdbcTemplate.update(
                        """
                        DELETE FROM auth_session_selection_challenges
                        WHERE identity_id = ?
                        """,
                        identityId
                );

                jdbcTemplate.update(
                        """
                        DELETE FROM auth_sessions
                        WHERE identity_id = ?
                        """,
                        identityId
                );

                jdbcTemplate.update(
                        """
                        DELETE FROM auth_password_credentials
                        WHERE identity_id = ?
                        """,
                        identityId
                );

                jdbcTemplate.update(
                        """
                        DELETE FROM auth_identities
                        WHERE id = ?
                        """,
                        identityId
                );
            }
        });
    }


    // ========================================================
    // CUSTOMER TOKEN REUSE
    // ========================================================

    @Test
    void consumedCustomerTokenRevokesSession() {

        CreatedSession original = createCustomerSession();

        rotationService.rotate(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        assertCompromisedSession(original.sessionId());
    }


    @Test
    void reuseRevokesCurrentActiveRefreshToken() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult replacement =
                rotationService.rotate(
                        original.refreshToken()
                );

        assertInvalidRefresh(original.refreshToken());

        assertEquals(
                RefreshTokenStatus.REVOKED,
                findToken(replacement.refreshToken())
                        .getStatus()
        );

        assertNotNull(
                findToken(replacement.refreshToken())
                        .getRevokedAt()
        );
    }


    @Test
    void reusePreservesConsumedTokenHistory() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult replacement =
                rotationService.rotate(
                        original.refreshToken()
                );

        RefreshToken before =
                findToken(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        RefreshToken after =
                findToken(original.refreshToken());

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                after.getStatus()
        );

        assertEquals(
                before.getConsumedAt(),
                after.getConsumedAt()
        );

        assertEquals(
                findToken(replacement.refreshToken()).getId(),
                after.getReplacedByTokenId()
        );
    }


    @Test
    void replayOfOldestTokenRevokesLatestToken() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult first =
                rotationService.rotate(
                        original.refreshToken()
                );

        RefreshSessionResult second =
                rotationService.rotate(
                        first.refreshToken()
                );

        RefreshSessionResult third =
                rotationService.rotate(
                        second.refreshToken()
                );

        assertInvalidRefresh(original.refreshToken());

        assertCompromisedSession(original.sessionId());

        assertEquals(
                RefreshTokenStatus.REVOKED,
                findToken(third.refreshToken()).getStatus()
        );

        assertEquals(
                3L,
                countTokens(original.sessionId(), "CONSUMED")
        );
    }


    @Test
    void rejectsLatestTokenAfterReuseDetection() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult replacement =
                rotationService.rotate(
                        original.refreshToken()
                );

        assertInvalidRefresh(original.refreshToken());

        assertInvalidRefresh(replacement.refreshToken());

        assertCompromisedSession(original.sessionId());
    }


    @Test
    void revocationCommitsDespiteAuthenticationException() {

        CreatedSession original = createCustomerSession();

        rotationService.rotate(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        transactionTemplate.executeWithoutResult(status -> {

            AuthSession persisted =
                    sessionRepository
                            .findById(original.sessionId())
                            .orElseThrow();

            assertEquals(
                    SessionStatus.REVOKED,
                    persisted.getStatus()
            );

            assertEquals(
                    SessionRevocationReason.REFRESH_TOKEN_REUSE,
                    persisted.getRevocationReason()
            );

            assertEquals(
                    0L,
                    countTokens(
                            original.sessionId(),
                            "ACTIVE"
                    )
            );
        });
    }


    // ========================================================
    // IDEMPOTENT REPLAY REJECTION
    // ========================================================

    @Test
    void repeatedReplayPreservesOriginalRevocationTime() {

        CreatedSession original = createCustomerSession();

        rotationService.rotate(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        Instant firstRevocation =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getRevokedAt();

        assertInvalidRefresh(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        Instant finalRevocation =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getRevokedAt();

        assertEquals(
                firstRevocation,
                finalRevocation
        );
    }


    @Test
    void replayDoesNotCreateAdditionalRefreshTokens() {

        CreatedSession original = createCustomerSession();

        rotationService.rotate(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        assertEquals(
                2L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_refresh_tokens
                        WHERE session_id = ?
                        """,
                        Long.class,
                        original.sessionId()
                )
        );
    }


    // ========================================================
    // STAFF SESSION ISOLATION
    // ========================================================

    @Test
    void staffReuseRevokesOnlyCompromisedSession() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "Device A"
                ).session();

        CreatedSession second =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "Device B"
                ).session();

        rotationService.rotate(first.refreshToken());

        assertInvalidRefresh(first.refreshToken());

        assertCompromisedSession(first.sessionId());

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(second.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(second.refreshToken()).getStatus()
        );
    }


    @Test
    void unaffectedStaffSessionCanStillRefresh() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "Device A"
                ).session();

        CreatedSession second =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "Device B"
                ).session();

        rotationService.rotate(first.refreshToken());

        assertInvalidRefresh(first.refreshToken());

        RefreshSessionResult result =
                rotationService.rotate(
                        second.refreshToken()
                );

        assertEquals(
                second.sessionId(),
                result.sessionId()
        );

        assertNotEquals(
                second.refreshToken(),
                result.refreshToken()
        );
    }


    // ========================================================
    // CUSTOMER SESSION REPLACEMENT ISOLATION
    // ========================================================

    @Test
    void replayFromReplacedSessionDoesNotRevokeNewSession() {

        CreatedSession original = createCustomerSession();

        rotationService.rotate(original.refreshToken());

        CreatedSession replacement =
                creationService.createCustomerSession(
                        original.identityId(),
                        "New Device"
                ).session();

        assertInvalidRefresh(original.refreshToken());

        AuthSession oldSession =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                SessionRevocationReason.SESSION_REPLACED,
                oldSession.getRevocationReason()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(replacement.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(replacement.refreshToken())
                        .getStatus()
        );
    }


    @Test
    void customerCanAuthenticateAgainAfterReuse() {

        CreatedSession original = createCustomerSession();

        rotationService.rotate(original.refreshToken());

        assertInvalidRefresh(original.refreshToken());

        CreatedSession newSession =
                creationService.createCustomerSession(
                        original.identityId(),
                        "Authenticated Again"
                ).session();

        assertNotEquals(
                original.sessionId(),
                newSession.sessionId()
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        original.identityId(),
                        SessionStatus.ACTIVE
                )
        );

        assertNotNull(
                rotationService.rotate(
                        newSession.refreshToken()
                )
        );
    }


    // ========================================================
    // INVALID TOKEN ISOLATION
    // ========================================================

    @Test
    void unknownTokenDoesNotRevokeExistingSession() {

        CreatedSession original = createCustomerSession();

        String unknownToken =
                tokenService.generateRefreshToken()
                        .tokenValue();

        assertInvalidRefresh(unknownToken);

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getStatus()
        );
    }


    @Test
    void malformedTokenDoesNotRevokeExistingSession() {

        CreatedSession original = createCustomerSession();

        assertInvalidRefresh("malformed-token");

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(original.refreshToken())
                        .getStatus()
        );
    }


    @Test
    void revokedTokenIsNotTreatedAsConsumedTokenReuse() {

        CreatedSession original = createCustomerSession();

        transactionTemplate.executeWithoutResult(status -> {

            RefreshToken token =
                    refreshTokenRepository
                            .findActiveBySessionIdForUpdate(
                                    original.sessionId()
                            )
                            .orElseThrow();

            token.revoke(Instant.now());
        });

        assertInvalidRefresh(original.refreshToken());

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getStatus()
        );
    }


    // ========================================================
    // TRANSACTION BOUNDARY
    // ========================================================

    @Test
    void rejectsInvocationInsideExistingTransaction() {

        CreatedSession original = createCustomerSession();

        assertThrows(
                IllegalTransactionStateException.class,
                () -> transactionTemplate.execute(status ->
                        rotationService.rotate(
                                original.refreshToken()
                        )
                )
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(original.refreshToken())
                        .getStatus()
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private void assertCompromisedSession(UUID sessionId) {

        AuthSession session =
                sessionRepository
                        .findById(sessionId)
                        .orElseThrow();

        assertEquals(
                SessionStatus.REVOKED,
                session.getStatus()
        );

        assertEquals(
                SessionRevocationReason.REFRESH_TOKEN_REUSE,
                session.getRevocationReason()
        );

        assertNotNull(session.getRevokedAt());

        assertEquals(
                0L,
                countTokens(sessionId, "ACTIVE")
        );
    }


    private void assertInvalidRefresh(String rawToken) {

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> rotationService.rotate(rawToken)
                );

        assertEquals(
                AveraException.Kind.UNAUTHORIZED,
                exception.getKind()
        );

        assertEquals(
                "INVALID_REFRESH_TOKEN",
                exception.getCode()
        );
    }


    private CreatedSession createCustomerSession() {

        UUID identityId =
                transactionTemplate.execute(status -> {

                    String mobile =
                            "+199" + "%012d".formatted(
                                    ThreadLocalRandom.current()
                                            .nextLong(
                                                    1_000_000_000_000L
                                            )
                            );

                    return identityRepository
                            .saveAndFlush(
                                    AuthIdentity
                                            .createVerifiedCustomer(
                                                    mobile,
                                                    Instant.now()
                                            )
                            )
                            .getId();
                });

        assertNotNull(identityId);

        createdIdentities.add(identityId);

        return creationService.createCustomerSession(
                identityId,
                "Customer Device"
        ).session();
    }


    private UUID createStaffIdentity() {

        UUID identityId =
                transactionTemplate.execute(status -> {

                    Instant now = Instant.now();

                    AuthIdentity identity =
                            AuthIdentity.createStaff(
                                    null,
                                    "reuse-" + UUID.randomUUID()
                                            + "@example.test",
                                    now
                            );

                    identity.activateAfterPasswordChange(now);

                    identity =
                            identityRepository.saveAndFlush(
                                    identity
                            );

                    PasswordCredential credential =
                            PasswordCredential
                                    .createTemporaryCredential(
                                            identity.getId(),
                                            "test-temporary-hash",
                                            now
                                    );

                    credential.changePassword(
                            "test-permanent-hash",
                            now
                    );

                    credentialRepository.saveAndFlush(
                            credential
                    );

                    return identity.getId();
                });

        assertNotNull(identityId);

        createdIdentities.add(identityId);

        return identityId;
    }


    private RefreshToken findToken(String rawToken) {

        return refreshTokenRepository
                .findByTokenHash(
                        tokenService.hashRefreshToken(rawToken)
                                .orElseThrow()
                )
                .orElseThrow();
    }


    private long countTokens(
            UUID sessionId,
            String status
    ) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM auth_refresh_tokens
                WHERE session_id = ?
                  AND status = ?
                """,
                Long.class,
                sessionId,
                status
        );
    }
}