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
import org.springframework.dao.DataIntegrityViolationException;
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
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest
@ActiveProfiles("test")
class RefreshTokenRotationConcurrencyIntegrationTest {

    @Autowired
    private SessionCreationService creationService;

    @Autowired
    private RefreshTokenRotationService rotationService;

    @MockitoSpyBean
    private SessionTokenService tokenService;

    @Autowired
    private AuthIdentityRepository identityRepository;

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

                // Delete complete token chains in one statement.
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
                        DELETE FROM auth_sessions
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
    // CONCURRENT REFRESH
    // ========================================================

    @Test
    void concurrentRefreshAllowsOnlyOneRotation()
            throws Exception {

        CreatedSession original = createCustomerSession();

        List<String> outcomes =
                executeConcurrently(
                        () -> attemptRefresh(
                                original.refreshToken()
                        ),

                        () -> attemptRefresh(
                                original.refreshToken()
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
                        .filter("INVALID_REFRESH_TOKEN"::equals)
                        .count()
        );

        assertEquals(
                0L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "CONSUMED")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "REVOKED")
        );

        AuthSession session =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                SessionStatus.REVOKED,
                session.getStatus()
        );

        assertEquals(
                SessionRevocationReason.REFRESH_TOKEN_REUSE,
                session.getRevocationReason()
        );
    }


    @Test
    void fiveConcurrentRefreshRequestsProduceOneReplacement()
            throws Exception {

        CreatedSession original = createCustomerSession();

        List<Callable<String>> operations =
                new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            operations.add(
                    () -> attemptRefresh(
                            original.refreshToken()
                    )
            );
        }

        List<String> outcomes =
                executeConcurrently(operations);

        assertEquals(
                1L,
                outcomes.stream()
                        .filter("SUCCESS"::equals)
                        .count()
        );

        assertEquals(
                4L,
                outcomes.stream()
                        .filter("INVALID_REFRESH_TOKEN"::equals)
                        .count()
        );

        assertEquals(
                0L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "CONSUMED")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "REVOKED")
        );

        AuthSession session =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                SessionStatus.REVOKED,
                session.getStatus()
        );

        assertEquals(
                SessionRevocationReason.REFRESH_TOKEN_REUSE,
                session.getRevocationReason()
        );
    }

    @Test
    void concurrentReplayAndValidRefreshRevokeTokenFamily()
            throws Exception {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult replacement =
                rotationService.rotate(
                        original.refreshToken()
                );

        List<String> outcomes =
                executeConcurrently(
                        () -> attemptRefresh(
                                original.refreshToken()
                        ),

                        () -> attemptRefresh(
                                replacement.refreshToken()
                        )
                );

        assertTrue(
                outcomes.contains("INVALID_REFRESH_TOKEN")
        );

        AuthSession session =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                SessionStatus.REVOKED,
                session.getStatus()
        );

        assertEquals(
                SessionRevocationReason.REFRESH_TOKEN_REUSE,
                session.getRevocationReason()
        );

        assertEquals(
                0L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "REVOKED")
        );
    }

    @Test
    void reuseRevocationFailureRollsBackSecurityChanges() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult replacement =
                rotationService.rotate(
                        original.refreshToken()
                );

        // Simulate a database rejection of session revocation.
        // The test constraint affects only this session.

        String constraintName =
                "test_reuse_" + UUID.randomUUID()
                        .toString()
                        .replace("-", "");

        jdbcTemplate.execute(
                """
                ALTER TABLE auth_sessions
                ADD CONSTRAINT %s
                CHECK (
                    id <> '%s'::uuid
                    OR status <> 'REVOKED'
                )
                """.formatted(
                        constraintName,
                        original.sessionId()
                )
        );

        try {

            assertThrows(
                    DataIntegrityViolationException.class,
                    () -> rotationService.rotate(
                            original.refreshToken()
                    )
            );

        } finally {

            jdbcTemplate.execute(
                    "ALTER TABLE auth_sessions DROP CONSTRAINT "
                            + constraintName
            );
        }

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(replacement.refreshToken())
                        .getStatus()
        );

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                findToken(original.refreshToken())
                        .getStatus()
        );

        // A subsequent replay must successfully revoke the session.

        assertThrows(
                AveraException.class,
                () -> rotationService.rotate(
                        original.refreshToken()
                )
        );

        assertEquals(
                SessionStatus.REVOKED,
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getStatus()
        );
    }

    @Test
    void concurrentRefreshForDifferentIdentitiesSucceeds()
            throws Exception {

        CreatedSession first = createCustomerSession();

        CreatedSession second = createCustomerSession();

        List<String> outcomes =
                executeConcurrently(
                        () -> attemptRefresh(
                                first.refreshToken()
                        ),

                        () -> attemptRefresh(
                                second.refreshToken()
                        )
                );

        assertEquals(
                2L,
                outcomes.stream()
                        .filter("SUCCESS"::equals)
                        .count()
        );

        assertEquals(
                1L,
                countTokens(first.sessionId(), "ACTIVE")
        );

        assertEquals(
                1L,
                countTokens(second.sessionId(), "ACTIVE")
        );
    }


    // ========================================================
    // REFRESH AND CUSTOMER SESSION REPLACEMENT RACE
    // ========================================================

    @Test
    void concurrentRefreshAndCustomerLoginPreserveSessionLimit()
            throws Exception {

        CreatedSession original = createCustomerSession();

        List<String> outcomes =
                executeConcurrently(
                        () -> attemptRefresh(
                                original.refreshToken()
                        ),

                        () -> {

                            creationService.createCustomerSession(
                                    original.identityId(),
                                    "New Device"
                            );

                            return "LOGIN_SUCCESS";
                        }
                );

        assertTrue(outcomes.contains("LOGIN_SUCCESS"));

        assertTrue(
                outcomes.contains("SUCCESS")
                        || outcomes.contains("INVALID_REFRESH_TOKEN")
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        original.identityId(),
                        SessionStatus.ACTIVE
                )
        );

        assertEquals(
                SessionStatus.REVOKED,
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                0L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                1L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_refresh_tokens t
                        JOIN auth_sessions s
                            ON s.id = t.session_id
                        WHERE s.identity_id = ?
                          AND t.status = 'ACTIVE'
                        """,
                        Long.class,
                        original.identityId()
                )
        );
    }


    // ========================================================
    // TRANSACTION ROLLBACK
    // ========================================================

    @Test
    void tokenGenerationFailurePreservesOriginalToken() {

        CreatedSession original = createCustomerSession();

        doThrow(
                new IllegalStateException(
                        "Simulated token generation failure."
                )
        ).when(tokenService).generateRefreshToken();

        try {

            assertThrows(
                    IllegalStateException.class,
                    () -> rotationService.rotate(
                            original.refreshToken()
                    )
            );

        } finally {

            reset(tokenService);
        }

        assertOriginalState(original);

        RefreshSessionResult successful =
                rotationService.rotate(original.refreshToken());

        assertNotNull(successful.refreshToken());
    }


    @Test
    void duplicateTokenHashRollsBackEntireRotation() {

        CreatedSession original = createCustomerSession();

        byte[] originalHash =
                tokenService.hashRefreshToken(
                        original.refreshToken()
                ).orElseThrow();

        GeneratedSessionToken duplicate =
                new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        original.refreshToken(),
                        originalHash
                );

        doReturn(duplicate)
                .when(tokenService)
                .generateRefreshToken();

        try {

            assertThrows(
                    DataIntegrityViolationException.class,
                    () -> rotationService.rotate(
                            original.refreshToken()
                    )
            );

        } finally {

            reset(tokenService);
        }

        assertOriginalState(original);
    }


    @Test
    void successfulRotationCommitsReplacementForeignKey() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult result =
                rotationService.rotate(original.refreshToken());

        RefreshToken consumed =
                findToken(original.refreshToken());

        RefreshToken replacement =
                findToken(result.refreshToken());

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                consumed.getStatus()
        );

        assertEquals(
                replacement.getId(),
                consumed.getReplacedByTokenId()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                replacement.getStatus()
        );

        assertEquals(
                consumed.getSessionId(),
                replacement.getSessionId()
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private void assertOriginalState(CreatedSession original) {

        RefreshToken token =
                findToken(original.refreshToken());

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                token.getStatus()
        );

        assertNull(token.getConsumedAt());

        assertNull(token.getReplacedByTokenId());

        AuthSession session =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                SessionStatus.ACTIVE,
                session.getStatus()
        );

        assertEquals(
                original.createdAt(),
                session.getLastRefreshedAt()
        );

        assertEquals(
                original.idleExpiresAt(),
                session.getIdleExpiresAt()
        );

        assertEquals(
                original.absoluteExpiresAt(),
                session.getAbsoluteExpiresAt()
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                0L,
                countTokens(original.sessionId(), "CONSUMED")
        );
    }


    private String attemptRefresh(String rawToken) {

        try {

            rotationService.rotate(rawToken);

            return "SUCCESS";

        } catch (AveraException exception) {

            return exception.getCode();
        }
    }


    private List<String> executeConcurrently(
            Callable<String> first,
            Callable<String> second
    ) throws Exception {

        return executeConcurrently(
                List.of(first, second)
        );
    }


    private List<String> executeConcurrently(
            List<Callable<String>> operations
    ) throws Exception {

        ExecutorService executor =
                Executors.newFixedThreadPool(
                        operations.size()
                );

        CountDownLatch ready =
                new CountDownLatch(operations.size());

        CountDownLatch start =
                new CountDownLatch(1);

        List<Future<String>> futures =
                new ArrayList<>();

        try {

            for (Callable<String> operation : operations) {

                futures.add(
                        executor.submit(() -> {

                            ready.countDown();

                            if (!start.await(
                                    10,
                                    TimeUnit.SECONDS
                            )) {

                                throw new IllegalStateException(
                                        "Concurrent start timed out."
                                );
                            }

                            return operation.call();
                        })
                );
            }

            assertTrue(
                    ready.await(10, TimeUnit.SECONDS)
            );

            start.countDown();

            List<String> results =
                    new ArrayList<>();

            for (Future<String> future : futures) {

                results.add(
                        future.get(30, TimeUnit.SECONDS)
                );
            }

            return results;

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