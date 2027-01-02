package com.avera;

import com.avera.auth.internal.entity.*;
import com.avera.auth.internal.repository.*;
import com.avera.auth.internal.session.*;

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
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest
@ActiveProfiles("test")
class SessionCreationConcurrencyIntegrationTest {

    @Autowired
    private SessionCreationService sessionCreationService;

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
    // CONCURRENT CUSTOMER LOGIN
    // ========================================================

    @Test
    void concurrentCustomerLoginsMaintainOneActiveSession()
            throws Exception {

        UUID identityId = createCustomer();

        List<Callable<SessionCreationResult>> operations =
                new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            String deviceName = "Customer Device " + i;

            operations.add(
                    () -> sessionCreationService
                            .createCustomerSession(
                                    identityId,
                                    deviceName
                            )
            );
        }

        List<SessionCreationResult> results =
                executeConcurrently(operations);

        assertEquals(5, results.size());

        assertTrue(
                results.stream()
                        .allMatch(
                                SessionCreationResult
                                        ::isSessionCreated
                        )
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );

        assertEquals(
                4L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.REVOKED
                )
        );

        assertEquals(
                1L,
                countActiveRefreshTokens(identityId)
        );

        assertEquals(
                4L,
                countRevokedRefreshTokens(identityId)
        );
    }


    // ========================================================
    // CONCURRENT STAFF LOGIN
    // ========================================================

    @Test
    void concurrentStaffLoginsNeverExceedTwoSessions()
            throws Exception {

        UUID identityId = createStaff();

        List<Callable<SessionCreationResult>> operations =
                new ArrayList<>();

        for (int i = 0; i < 5; i++) {

            String deviceName = "Staff Device " + i;

            operations.add(
                    () -> sessionCreationService
                            .createStaffSession(
                                    identityId,
                                    2L,
                                    deviceName
                            )
            );
        }

        List<SessionCreationResult> results =
                executeConcurrently(operations);

        long successful =
                results.stream()
                        .filter(
                                SessionCreationResult
                                        ::isSessionCreated
                        )
                        .count();

        long limited =
                results.stream()
                        .filter(
                                SessionCreationResult
                                        ::isSessionLimitReached
                        )
                        .count();

        assertEquals(2L, successful);

        assertEquals(3L, limited);

        assertEquals(
                2L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );

        assertEquals(
                0L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.REVOKED
                )
        );

        assertEquals(
                2L,
                countActiveRefreshTokens(identityId)
        );
    }


    @Test
    void concurrentStaffLoginsWithOneExistingSession()
            throws Exception {

        UUID identityId = createStaff();

        CreatedSession existing =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "Existing Device"
                        )
                        .session();

        List<SessionCreationResult> results =
                executeConcurrently(
                        List.of(
                                () -> sessionCreationService
                                        .createStaffSession(
                                                identityId,
                                                2L,
                                                "Device A"
                                        ),

                                () -> sessionCreationService
                                        .createStaffSession(
                                                identityId,
                                                2L,
                                                "Device B"
                                        )
                        )
                );

        assertEquals(
                1L,
                results.stream()
                        .filter(
                                SessionCreationResult
                                        ::isSessionCreated
                        )
                        .count()
        );

        assertEquals(
                1L,
                results.stream()
                        .filter(
                                SessionCreationResult
                                        ::isSessionLimitReached
                        )
                        .count()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(existing.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                2L,
                countActiveRefreshTokens(identityId)
        );
    }


    // ========================================================
    // TRANSACTION ROLLBACK
    // ========================================================

    @Test
    void customerReplacementRollsBackWhenTokenGenerationFails() {

        UUID identityId = createCustomer();

        CreatedSession original =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Original Device"
                        )
                        .session();

        doThrow(
                new IllegalStateException(
                        "Simulated token generation failure."
                )
        ).when(tokenService).generateRefreshToken();

        try {

            assertThrows(
                    IllegalStateException.class,
                    () -> sessionCreationService
                            .createCustomerSession(
                                    identityId,
                                    "Replacement Device"
                            )
            );

        } finally {

            reset(tokenService);
        }

        AuthSession persisted =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                SessionStatus.ACTIVE,
                persisted.getStatus()
        );

        assertNull(persisted.getRevokedAt());

        assertTrue(
                refreshTokenRepository
                        .findActiveBySessionId(
                                original.sessionId()
                        )
                        .isPresent()
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );

        assertEquals(
                0L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.REVOKED
                )
        );
    }


    @Test
    void failedRefreshTokenInsertRollsBackNewSession() {

        UUID identityId = createCustomer();

        CreatedSession original =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Original Device"
                        )
                        .session();

        byte[] originalHash =
                tokenService
                        .hashRefreshToken(
                                original.refreshToken()
                        )
                        .orElseThrow();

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
                    org.springframework.dao
                            .DataIntegrityViolationException.class,

                    () -> sessionCreationService
                            .createCustomerSession(
                                    identityId,
                                    "Replacement Device"
                            )
            );

        } finally {

            reset(tokenService);
        }

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                1L,
                countActiveRefreshTokens(identityId)
        );

        assertEquals(
                0L,
                countRevokedRefreshTokens(identityId)
        );

        assertEquals(
                1L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_sessions
                        WHERE identity_id = ?
                        """,
                        Long.class,
                        identityId
                )
        );
    }


    @Test
    void failedStaffSessionCreationDoesNotConsumeSlot() {

        UUID identityId = createStaff();

        doThrow(
                new IllegalStateException(
                        "Simulated token generation failure."
                )
        ).when(tokenService).generateRefreshToken();

        try {

            assertThrows(
                    IllegalStateException.class,
                    () -> sessionCreationService
                            .createStaffSession(
                                    identityId,
                                    2L,
                                    "Failed Device"
                            )
            );

        } finally {

            reset(tokenService);
        }

        assertEquals(
                0L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );

        CreatedSession successful =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "Successful Device"
                        )
                        .session();

        assertEquals(
                1,
                sessionRepository
                        .findById(successful.sessionId())
                        .orElseThrow()
                        .getSessionSlot()
        );
    }


    // ========================================================
    // CONCURRENCY HELPERS
    // ========================================================

    private List<SessionCreationResult> executeConcurrently(
            List<Callable<SessionCreationResult>> operations
    ) throws Exception {

        ExecutorService executor =
                Executors.newFixedThreadPool(
                        operations.size()
                );

        CountDownLatch ready =
                new CountDownLatch(operations.size());

        CountDownLatch start =
                new CountDownLatch(1);

        List<Future<SessionCreationResult>> futures =
                new ArrayList<>();

        try {

            for (Callable<SessionCreationResult> operation :
                    operations) {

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
                    ready.await(
                            10,
                            TimeUnit.SECONDS
                    )
            );

            start.countDown();

            List<SessionCreationResult> results =
                    new ArrayList<>();

            for (Future<SessionCreationResult> future :
                    futures) {

                results.add(
                        future.get(
                                30,
                                TimeUnit.SECONDS
                        )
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


    // ========================================================
    // DATABASE HELPERS
    // ========================================================

    private long countActiveRefreshTokens(UUID identityId) {

        return countRefreshTokens(
                identityId,
                "ACTIVE"
        );
    }


    private long countRevokedRefreshTokens(UUID identityId) {

        return countRefreshTokens(
                identityId,
                "REVOKED"
        );
    }


    private long countRefreshTokens(
            UUID identityId,
            String status
    ) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM auth_refresh_tokens t
                JOIN auth_sessions s
                    ON s.id = t.session_id
                WHERE s.identity_id = ?
                  AND t.status = ?
                """,
                Long.class,
                identityId,
                status
        );
    }


    private UUID createCustomer() {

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

        return identityId;
    }


    private UUID createStaff() {

        UUID identityId =
                transactionTemplate.execute(status -> {

                    Instant now = Instant.now();

                    AuthIdentity identity =
                            AuthIdentity.createStaff(
                                    null,
                                    "concurrency-"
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

        return identityId;
    }
}