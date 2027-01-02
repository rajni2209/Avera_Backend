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
class SessionRevocationIntegrationTest {

    @Autowired
    private SessionCreationService creationService;

    @Autowired
    private SessionLogoutService logoutService;

    @Autowired
    private SessionRevocationService revocationService;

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
    // CUSTOMER LOGOUT
    // ========================================================

    @Test
    void customerLogoutRevokesSession() {

        CreatedSession session = createCustomerSession();

        SessionRevocationResult result =
                logoutService.logout(
                        session.identityId(),
                        session.sessionId()
                );

        assertEquals(1, result.revokedSessions());

        assertEquals(1, result.revokedRefreshTokens());

        assertEquals(0, result.revokedSelectionChallenges());

        assertRevoked(
                session,
                SessionRevocationReason.LOGOUT
        );
    }


    @Test
    void customerLogoutRevokesRefreshToken() {

        CreatedSession session = createCustomerSession();

        logoutService.logout(
                session.identityId(),
                session.sessionId()
        );

        assertEquals(
                RefreshTokenStatus.REVOKED,
                findToken(session.refreshToken()).getStatus()
        );
    }


    @Test
    void loggedOutCustomerCannotRefresh() {

        CreatedSession session = createCustomerSession();

        logoutService.logout(
                session.identityId(),
                session.sessionId()
        );

        assertInvalidRefresh(session.refreshToken());
    }


    @Test
    void customerCanLoginAgainAfterLogout() {

        CreatedSession original = createCustomerSession();

        logoutService.logout(
                original.identityId(),
                original.sessionId()
        );

        CreatedSession replacement =
                creationService.createCustomerSession(
                        original.identityId(),
                        "New Device"
                ).session();

        assertNotEquals(
                original.sessionId(),
                replacement.sessionId()
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        original.identityId(),
                        SessionStatus.ACTIVE
                )
        );
    }


    @Test
    void repeatedLogoutIsIdempotent() {

        CreatedSession session = createCustomerSession();

        logoutService.logout(
                session.identityId(),
                session.sessionId()
        );

        Instant firstRevokedAt =
                findSession(session.sessionId())
                        .getRevokedAt();

        SessionRevocationResult second =
                logoutService.logout(
                        session.identityId(),
                        session.sessionId()
                );

        assertFalse(second.hasChanges());

        assertEquals(
                firstRevokedAt,
                findSession(session.sessionId())
                        .getRevokedAt()
        );
    }


    @Test
    void logoutPreservesConsumedTokenHistory() {

        CreatedSession original = createCustomerSession();

        RefreshSessionResult replacement =
                rotationService.rotate(
                        original.refreshToken()
                );

        logoutService.logout(
                original.identityId(),
                original.sessionId()
        );

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                findToken(original.refreshToken()).getStatus()
        );

        assertEquals(
                RefreshTokenStatus.REVOKED,
                findToken(replacement.refreshToken()).getStatus()
        );
    }


    // ========================================================
    // OWNERSHIP PROTECTION
    // ========================================================

    @Test
    void cannotLogoutAnotherIdentitySession() {

        CreatedSession first = createCustomerSession();

        CreatedSession second = createCustomerSession();

        SessionRevocationResult result =
                logoutService.logout(
                        first.identityId(),
                        second.sessionId()
                );

        assertFalse(result.hasChanges());

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(second.sessionId()).getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(second.refreshToken()).getStatus()
        );
    }


    @Test
    void unknownSessionLogoutDoesNotChangeExistingSession() {

        CreatedSession session = createCustomerSession();

        SessionRevocationResult result =
                logoutService.logout(
                        session.identityId(),
                        UUID.randomUUID()
                );

        assertFalse(result.hasChanges());

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(session.sessionId()).getStatus()
        );
    }


    // ========================================================
    // STAFF CURRENT DEVICE LOGOUT
    // ========================================================

    @Test
    void staffLogoutPreservesSecondSession() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        logoutService.logout(
                identityId,
                first.sessionId()
        );

        assertRevoked(
                first,
                SessionRevocationReason.LOGOUT
        );

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(second.sessionId()).getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(second.refreshToken()).getStatus()
        );
    }


    @Test
    void unaffectedStaffSessionCanRefresh() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        logoutService.logout(
                identityId,
                first.sessionId()
        );

        RefreshSessionResult result =
                rotationService.rotate(
                        second.refreshToken()
                );

        assertEquals(
                second.sessionId(),
                result.sessionId()
        );
    }


    // ========================================================
    // STAFF LOGOUT ALL
    // ========================================================

    @Test
    void staffLogoutAllRevokesBothSessions() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        SessionRevocationResult result =
                logoutService.logoutAll(
                        identityId,
                        first.sessionId()
                );

        assertEquals(2, result.revokedSessions());

        assertEquals(2, result.revokedRefreshTokens());

        assertRevoked(
                first,
                SessionRevocationReason.LOGOUT_ALL
        );

        assertRevoked(
                second,
                SessionRevocationReason.LOGOUT_ALL
        );
    }


    @Test
    void staffLogoutAllRejectsBothRefreshTokens() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        logoutService.logoutAll(
                identityId,
                first.sessionId()
        );

        assertInvalidRefresh(first.refreshToken());

        assertInvalidRefresh(second.refreshToken());
    }


    @Test
    void staffLogoutAllRevokesSelectionChallenge() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        createStaffSession(identityId, "Device B");

        SessionCreationResult third =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "Device C"
                );

        assertTrue(third.isSessionLimitReached());

        assertNotNull(third.selectionChallenge());

        SessionRevocationResult result =
                logoutService.logoutAll(
                        identityId,
                        first.sessionId()
                );

        assertEquals(1, result.revokedSelectionChallenges());

        assertEquals(
                0L,
                countActiveChallenges(identityId)
        );

        assertEquals(
                1L,
                countRevokedChallenges(identityId)
        );
    }


    @Test
    void customerCannotUseStaffLogoutAll() {

        CreatedSession session = createCustomerSession();

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> logoutService.logoutAll(
                                session.identityId(),
                                session.sessionId()
                        )
                );

        assertEquals(
                AveraException.Kind.FORBIDDEN,
                exception.getKind()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(session.sessionId()).getStatus()
        );
    }


    @Test
    void logoutAllRejectsAnotherIdentitySession() {

        UUID firstIdentity = createStaffIdentity();

        UUID secondIdentity = createStaffIdentity();

        CreatedSession first =
                createStaffSession(
                        firstIdentity,
                        "Device A"
                );

        CreatedSession second =
                createStaffSession(
                        secondIdentity,
                        "Device B"
                );

        assertThrows(
                AveraException.class,
                () -> logoutService.logoutAll(
                        firstIdentity,
                        second.sessionId()
                )
        );

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(first.sessionId()).getStatus()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(second.sessionId()).getStatus()
        );
    }


    @Test
    void revokedSessionCannotLogoutAll() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        logoutService.logout(
                identityId,
                first.sessionId()
        );

        assertThrows(
                AveraException.class,
                () -> logoutService.logoutAll(
                        identityId,
                        first.sessionId()
                )
        );

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(second.sessionId()).getStatus()
        );
    }


    // ========================================================
    // PASSWORD RESET REVOCATION
    // ========================================================

    @Test
    void passwordResetRevokesAllSessions() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        transactionTemplate.executeWithoutResult(status -> {

            identityRepository
                    .findByIdForUpdate(identityId)
                    .orElseThrow();

            PasswordCredential credential =
                    credentialRepository
                            .findByIdentityForUpdate(identityId)
                            .orElseThrow();

            credential.resetTemporaryPassword(
                    "reset-test-hash",
                    Instant.now()
            );

            revocationService.revokeAllSessions(
                    identityId,
                    SessionRevocationReason.PASSWORD_RESET
            );
        });

        assertRevoked(
                first,
                SessionRevocationReason.PASSWORD_RESET
        );

        assertRevoked(
                second,
                SessionRevocationReason.PASSWORD_RESET
        );

        PasswordCredential credential =
                credentialRepository.findById(identityId)
                        .orElseThrow();

        assertTrue(credential.isMustChangePassword());

        assertEquals(3L, credential.getCredentialVersion());
    }


    @Test
    void oldSessionCannotRefreshAfterPasswordChange() {

        UUID identityId = createStaffIdentity();

        CreatedSession original =
                createStaffSession(identityId, "Device A");

        transactionTemplate.executeWithoutResult(status -> {

            identityRepository
                    .findByIdForUpdate(identityId)
                    .orElseThrow();

            PasswordCredential credential =
                    credentialRepository
                            .findByIdentityForUpdate(identityId)
                            .orElseThrow();

            credential.resetTemporaryPassword(
                    "reset-test-hash",
                    Instant.now()
            );

            revocationService.revokeAllSessions(
                    identityId,
                    SessionRevocationReason.PASSWORD_RESET
            );
        });

        transactionTemplate.executeWithoutResult(status -> {

            identityRepository
                    .findByIdForUpdate(identityId)
                    .orElseThrow();

            PasswordCredential credential =
                    credentialRepository
                            .findByIdentityForUpdate(identityId)
                            .orElseThrow();

            credential.changePassword(
                    "new-permanent-test-hash",
                    Instant.now()
            );

            revocationService.revokeAllSessions(
                    identityId,
                    SessionRevocationReason.PASSWORD_CHANGED
            );
        });

        assertInvalidRefresh(original.refreshToken());

        assertRevoked(
                original,
                SessionRevocationReason.PASSWORD_RESET
        );

        assertEquals(
                4L,
                credentialRepository
                        .findById(identityId)
                        .orElseThrow()
                        .getCredentialVersion()
        );
    }


    @Test
    void passwordResetRevokesSelectionChallenge() {

        UUID identityId = createStaffIdentity();

        createStaffSession(identityId, "Device A");

        createStaffSession(identityId, "Device B");

        SessionCreationResult third =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "Device C"
                );

        assertTrue(third.isSessionLimitReached());

        transactionTemplate.executeWithoutResult(status -> {

            identityRepository
                    .findByIdForUpdate(identityId)
                    .orElseThrow();

            PasswordCredential credential =
                    credentialRepository
                            .findByIdentityForUpdate(identityId)
                            .orElseThrow();

            credential.resetTemporaryPassword(
                    "reset-test-hash",
                    Instant.now()
            );

            revocationService.revokeAllSessions(
                    identityId,
                    SessionRevocationReason.PASSWORD_RESET
            );
        });

        assertEquals(
                0L,
                countActiveChallenges(identityId)
        );

        assertEquals(
                1L,
                countRevokedChallenges(identityId)
        );
    }


    // ========================================================
    // ACCOUNT DISABLEMENT
    // ========================================================

    @Test
    void disabledCustomerSessionCanBeRevoked() {

        CreatedSession session = createCustomerSession();

        transactionTemplate.executeWithoutResult(status -> {

            identityRepository
                    .findByIdForUpdate(session.identityId())
                    .orElseThrow();

            jdbcTemplate.update(
                    """
                    UPDATE auth_identities
                    SET status = 'DISABLED'
                    WHERE id = ?
                    """,
                    session.identityId()
            );

            revocationService.revokeAllSessions(
                    session.identityId(),
                    SessionRevocationReason.IDENTITY_DISABLED
            );
        });

        assertRevoked(
                session,
                SessionRevocationReason.IDENTITY_DISABLED
        );

        assertInvalidRefresh(session.refreshToken());
    }


    @Test
    void disabledStaffSessionsCanBeRevoked() {

        UUID identityId = createStaffIdentity();

        CreatedSession first =
                createStaffSession(identityId, "Device A");

        CreatedSession second =
                createStaffSession(identityId, "Device B");

        transactionTemplate.executeWithoutResult(status -> {

            identityRepository
                    .findByIdForUpdate(identityId)
                    .orElseThrow();

            jdbcTemplate.update(
                    """
                    UPDATE auth_identities
                    SET status = 'DISABLED'
                    WHERE id = ?
                    """,
                    identityId
            );

            revocationService.revokeAllSessions(
                    identityId,
                    SessionRevocationReason.IDENTITY_DISABLED
            );
        });

        assertRevoked(
                first,
                SessionRevocationReason.IDENTITY_DISABLED
        );

        assertRevoked(
                second,
                SessionRevocationReason.IDENTITY_DISABLED
        );
    }


    // ========================================================
    // TRANSACTION ROLLBACK
    // ========================================================

    @Test
    void revocationRollsBackWithCallingTransaction() {

        CreatedSession session = createCustomerSession();

        assertThrows(
                IllegalStateException.class,
                () -> transactionTemplate.executeWithoutResult(
                        status -> {

                            revocationService.revokeAllSessions(
                                    session.identityId(),
                                    SessionRevocationReason.ADMIN_REVOKED
                            );

                            throw new IllegalStateException(
                                    "Simulated transaction failure."
                            );
                        }
                )
        );

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(session.sessionId()).getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(session.refreshToken()).getStatus()
        );
    }


    @Test
    void passwordResetAndRevocationRollbackTogether() {

        UUID identityId = createStaffIdentity();

        CreatedSession session =
                createStaffSession(identityId, "Device A");

        assertThrows(
                IllegalStateException.class,
                () -> transactionTemplate.executeWithoutResult(
                        status -> {

                            identityRepository
                                    .findByIdForUpdate(identityId)
                                    .orElseThrow();

                            PasswordCredential credential =
                                    credentialRepository
                                            .findByIdentityForUpdate(
                                                    identityId
                                            )
                                            .orElseThrow();

                            credential.resetTemporaryPassword(
                                    "reset-test-hash",
                                    Instant.now()
                            );

                            revocationService.revokeAllSessions(
                                    identityId,
                                    SessionRevocationReason.PASSWORD_RESET
                            );

                            throw new IllegalStateException(
                                    "Simulated reset failure."
                            );
                        }
                )
        );

        PasswordCredential credential =
                credentialRepository
                        .findById(identityId)
                        .orElseThrow();

        assertFalse(credential.isMustChangePassword());

        assertEquals(2L, credential.getCredentialVersion());

        assertEquals(
                SessionStatus.ACTIVE,
                findSession(session.sessionId()).getStatus()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(session.refreshToken()).getStatus()
        );
    }


    @Test
    void revocationRequiresExistingTransaction() {

        CreatedSession session = createCustomerSession();

        assertThrows(
                IllegalTransactionStateException.class,
                () -> revocationService.revokeAllSessions(
                        session.identityId(),
                        SessionRevocationReason.ADMIN_REVOKED
                )
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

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

                    return identityRepository.saveAndFlush(
                            AuthIdentity.createVerifiedCustomer(
                                    mobile,
                                    Instant.now()
                            )
                    ).getId();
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
                                    "logout-" + UUID.randomUUID()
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
                                            "temporary-test-hash",
                                            now
                                    );

                    credential.changePassword(
                            "permanent-test-hash",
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


    private CreatedSession createStaffSession(
            UUID identityId,
            String deviceName
    ) {

        SessionCreationResult result =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        deviceName
                );

        assertTrue(result.isSessionCreated());

        return result.session();
    }


    private AuthSession findSession(UUID sessionId) {

        return sessionRepository.findById(sessionId)
                .orElseThrow();
    }


    private RefreshToken findToken(String rawToken) {

        return refreshTokenRepository
                .findByTokenHash(
                        tokenService.hashRefreshToken(rawToken)
                                .orElseThrow()
                )
                .orElseThrow();
    }


    private void assertRevoked(
            CreatedSession session,
            SessionRevocationReason reason
    ) {

        AuthSession persisted =
                findSession(session.sessionId());

        assertEquals(
                SessionStatus.REVOKED,
                persisted.getStatus()
        );

        assertEquals(
                reason,
                persisted.getRevocationReason()
        );

        assertNotNull(persisted.getRevokedAt());

        assertEquals(
                0L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_refresh_tokens
                        WHERE session_id = ?
                          AND status = 'ACTIVE'
                        """,
                        Long.class,
                        session.sessionId()
                )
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


    private long countActiveChallenges(UUID identityId) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM auth_session_selection_challenges
                WHERE identity_id = ?
                  AND status = 'ACTIVE'
                """,
                Long.class,
                identityId
        );
    }


    private long countRevokedChallenges(UUID identityId) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM auth_session_selection_challenges
                WHERE identity_id = ?
                  AND status = 'REVOKED'
                """,
                Long.class,
                identityId
        );
    }
}