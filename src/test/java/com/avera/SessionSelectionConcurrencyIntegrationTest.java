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
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest
@ActiveProfiles("test")
class SessionSelectionConcurrencyIntegrationTest {

    @Autowired
    private SessionCreationService creationService;

    @Autowired
    private SessionSelectionService selectionService;

    @MockitoSpyBean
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
    private SessionSelectionChallengeRepository challengeRepository;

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
    // CONCURRENT CHALLENGE CONSUMPTION
    // ========================================================

    @Test
    void concurrentSelectionConsumesChallengeOnlyOnce()
            throws Exception {

        Fixture fixture = createFixture();

        List<String> outcomes =
                executeConcurrently(
                        () -> attemptSelection(
                                fixture.token(),
                                fixture.first().sessionId()
                        ),

                        () -> attemptSelection(
                                fixture.token(),
                                fixture.second().sessionId()
                        )
                );

        assertEquals(
                1L,
                outcomes.stream()
                        .filter("SUCCESS"::equals)
                        .count()
        );

        assertEquals(
                1L,
                outcomes.stream()
                        .filter(
                                "INVALID_SESSION_SELECTION_TOKEN"
                                        ::equals
                        )
                        .count()
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        fixture.identityId(),
                        SessionStatus.REVOKED
                )
        );

        assertEquals(
                SessionSelectionChallengeStatus.CONSUMED,
                findChallenge(fixture.token()).getStatus()
        );

        assertEquals(
                2L,
                countActiveRefreshTokens(fixture.identityId())
        );
    }


    @Test
    void concurrentCancellationAndSelectionHaveOneWinner()
            throws Exception {

        Fixture fixture = createFixture();

        List<String> outcomes =
                executeConcurrently(
                        () -> attemptSelection(
                                fixture.token(),
                                fixture.first().sessionId()
                        ),

                        () -> attemptCancellation(
                                fixture.token()
                        )
                );

        assertEquals(
                1L,
                outcomes.stream()
                        .filter("SUCCESS"::equals)
                        .count()
        );

        assertEquals(
                1L,
                outcomes.stream()
                        .filter(
                                "INVALID_SESSION_SELECTION_TOKEN"
                                        ::equals
                        )
                        .count()
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );

        SessionSelectionChallengeStatus status =
                findChallenge(fixture.token()).getStatus();

        assertTrue(
                status == SessionSelectionChallengeStatus.CONSUMED
                        || status
                        == SessionSelectionChallengeStatus.REVOKED
        );
    }


    @Test
    void concurrentChallengeIssuanceLeavesOnlyOneActiveChallenge()
            throws Exception {

        Fixture fixture = createFixture();

        List<String> tokens =
                executeConcurrently(
                        () -> creationService.createStaffSession(
                                        fixture.identityId(),
                                        2L,
                                        "Device C"
                                ).selectionChallenge()
                                .sessionManagementToken(),

                        () -> creationService.createStaffSession(
                                        fixture.identityId(),
                                        2L,
                                        "Device D"
                                ).selectionChallenge()
                                .sessionManagementToken()
                );

        assertNotEquals(tokens.get(0), tokens.get(1));

        assertEquals(
                1L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_session_selection_challenges
                        WHERE identity_id = ?
                          AND status = 'ACTIVE'
                        """,
                        Long.class,
                        fixture.identityId()
                )
        );

        assertEquals(
                SessionSelectionChallengeStatus.REVOKED,
                findChallenge(fixture.token()).getStatus()
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );
    }


    // ========================================================
    // TRANSACTION ROLLBACK
    // ========================================================

    @Test
    void replacementFailureRestoresChallengeAndOriginalSessions() {

        Fixture fixture = createFixture();

        doThrow(
                new IllegalStateException(
                        "Simulated token generation failure."
                )
        ).when(tokenService).generateRefreshToken();

        try {

            assertThrows(
                    IllegalStateException.class,
                    () -> selectionService.completeSelection(
                            fixture.token(),
                            fixture.first().sessionId()
                    )
            );

        } finally {

            reset(tokenService);
        }

        assertOriginalState(fixture);

        CreatedSession replacement =
                selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                );

        assertNotNull(replacement.sessionId());

        assertEquals(
                SessionSelectionChallengeStatus.CONSUMED,
                findChallenge(fixture.token()).getStatus()
        );
    }


    @Test
    void duplicateRefreshHashRollsBackEntireReplacement() {

        Fixture fixture = createFixture();

        byte[] originalHash =
                tokenService.hashRefreshToken(
                        fixture.first().refreshToken()
                ).orElseThrow();

        GeneratedSessionToken duplicate =
                new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        fixture.first().refreshToken(),
                        originalHash
                );

        doReturn(duplicate)
                .when(tokenService)
                .generateRefreshToken();

        try {

            assertThrows(
                    org.springframework.dao
                            .DataIntegrityViolationException.class,

                    () -> selectionService.completeSelection(
                            fixture.token(),
                            fixture.first().sessionId()
                    )
            );

        } finally {

            reset(tokenService);
        }

        assertOriginalState(fixture);

        assertEquals(
                2L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_sessions
                        WHERE identity_id = ?
                        """,
                        Long.class,
                        fixture.identityId()
                )
        );
    }


    @Test
    void invalidSelectionDoesNotConsumeChallenge() {

        Fixture fixture = createFixture();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.token(),
                        UUID.randomUUID()
                )
        );

        assertOriginalState(fixture);

        CreatedSession replacement =
                selectionService.completeSelection(
                        fixture.token(),
                        fixture.second().sessionId()
                );

        assertNotNull(replacement.sessionId());
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private void assertOriginalState(Fixture fixture) {

        assertEquals(
                SessionSelectionChallengeStatus.ACTIVE,
                findChallenge(fixture.token()).getStatus()
        );

        for (CreatedSession session :
                List.of(fixture.first(), fixture.second())) {

            assertEquals(
                    SessionStatus.ACTIVE,
                    sessionRepository
                            .findById(session.sessionId())
                            .orElseThrow()
                            .getStatus()
            );

            assertTrue(
                    refreshTokenRepository
                            .findActiveBySessionId(
                                    session.sessionId()
                            )
                            .isPresent()
            );
        }

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );

        assertEquals(
                2L,
                countActiveRefreshTokens(fixture.identityId())
        );
    }


    private String attemptSelection(
            String token,
            UUID sessionId
    ) {

        try {

            selectionService.completeSelection(
                    token,
                    sessionId
            );

            return "SUCCESS";

        } catch (AveraException exception) {

            return exception.getCode();
        }
    }


    private String attemptCancellation(String token) {

        try {

            selectionService.cancelSelection(token);

            return "SUCCESS";

        } catch (AveraException exception) {

            return exception.getCode();
        }
    }


    private List<String> executeConcurrently(
            Callable<String> first,
            Callable<String> second
    ) throws Exception {

        ExecutorService executor =
                Executors.newFixedThreadPool(2);

        CountDownLatch ready = new CountDownLatch(2);

        CountDownLatch start = new CountDownLatch(1);

        try {

            Future<String> firstFuture =
                    executor.submit(() -> {

                        ready.countDown();

                        if (!start.await(10, TimeUnit.SECONDS)) {

                            throw new IllegalStateException(
                                    "Concurrent start timed out."
                            );
                        }

                        return first.call();
                    });

            Future<String> secondFuture =
                    executor.submit(() -> {

                        ready.countDown();

                        if (!start.await(10, TimeUnit.SECONDS)) {

                            throw new IllegalStateException(
                                    "Concurrent start timed out."
                            );
                        }

                        return second.call();
                    });

            assertTrue(
                    ready.await(10, TimeUnit.SECONDS)
            );

            start.countDown();

            return List.of(
                    firstFuture.get(30, TimeUnit.SECONDS),
                    secondFuture.get(30, TimeUnit.SECONDS)
            );

        } finally {

            start.countDown();

            executor.shutdownNow();

            assertTrue(
                    executor.awaitTermination(
                            30,
                            TimeUnit.SECONDS
                    )
            );
        }
    }


    private Fixture createFixture() {

        UUID identityId =
                transactionTemplate.execute(status -> {

                    Instant now = Instant.now();

                    AuthIdentity identity =
                            AuthIdentity.createStaff(
                                    null,
                                    "selection-race-"
                                            + UUID.randomUUID()
                                            + "@example.test",
                                    now
                            );

                    identity.activateAfterPasswordChange(now);

                    identity =
                            identityRepository
                                    .saveAndFlush(identity);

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

                    credentialRepository
                            .saveAndFlush(credential);

                    return identity.getId();
                });

        assertNotNull(identityId);

        createdIdentities.add(identityId);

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

        String token =
                creationService.createStaffSession(
                                identityId,
                                2L,
                                "New Device"
                        ).selectionChallenge()
                        .sessionManagementToken();

        return new Fixture(
                identityId,
                first,
                second,
                token
        );
    }


    private SessionSelectionChallenge findChallenge(
            String token
    ) {

        return challengeRepository
                .findByTokenHash(
                        tokenService.hashSessionSelectionToken(token)
                                .orElseThrow()
                )
                .orElseThrow();
    }


    private long countActiveSessions(UUID identityId) {

        return sessionRepository
                .countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                );
    }


    private long countActiveRefreshTokens(UUID identityId) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM auth_refresh_tokens t
                JOIN auth_sessions s
                    ON s.id = t.session_id
                WHERE s.identity_id = ?
                  AND t.status = 'ACTIVE'
                """,
                Long.class,
                identityId
        );
    }


    private record Fixture(

            UUID identityId,

            CreatedSession first,

            CreatedSession second,

            String token

    ) {

        @Override
        public String toString() {

            return "Fixture[identityId=" + identityId
                    + ", token=[REDACTED]]";
        }
    }
}