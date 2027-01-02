package com.avera;

import com.avera.auth.internal.entity.*;
import com.avera.auth.internal.repository.*;
import com.avera.auth.internal.session.*;

import com.avera.common.api.AveraException;

import jakarta.persistence.EntityManager;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class SessionSelectionIntegrationTest {

    @Autowired
    private SessionCreationService creationService;

    @Autowired
    private SessionSelectionService selectionService;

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
    private SessionSelectionChallengeRepository challengeRepository;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private JdbcTemplate jdbcTemplate;


    @BeforeEach
    void verifyTestDatabase() {

        assertEquals(
                "avera_test",
                jdbcTemplate.queryForObject(
                        "SELECT current_database()",
                        String.class
                )
        );
    }


    @Test
    void thirdLoginIssuesSelectionChallenge() {

        Fixture fixture = createFixture();

        assertTrue(fixture.result().isSessionLimitReached());

        assertNull(fixture.result().session());

        assertNotNull(fixture.result().selectionChallenge());

        assertEquals(
                300L,
                fixture.result()
                        .selectionChallenge()
                        .expiresInSeconds()
        );

        assertEquals(
                2,
                fixture.result().activeSessions().size()
        );
    }


    @Test
    void persistsChallengeHashAndCredentialVersion() {

        Fixture fixture = createFixture();

        flushAndClear();

        SessionSelectionChallenge challenge =
                findChallenge(fixture.token());

        assertEquals(
                fixture.identityId(),
                challenge.getIdentityId()
        );

        assertEquals(
                SessionSelectionChallengeStatus.ACTIVE,
                challenge.getStatus()
        );

        assertEquals(
                2L,
                challenge.getCredentialVersion()
        );

        assertEquals(
                "New Device",
                challenge.getDeviceName()
        );
    }


    @Test
    void issuingChallengePreservesExistingSessions() {

        Fixture fixture = createFixture();

        flushAndClear();

        assertSessionStatus(
                fixture.first().sessionId(),
                SessionStatus.ACTIVE
        );

        assertSessionStatus(
                fixture.second().sessionId(),
                SessionStatus.ACTIVE
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );
    }


    @Test
    void replacesSelectedFirstSession() {

        Fixture fixture = createFixture();

        CreatedSession replacement =
                selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                );

        flushAndClear();

        assertSessionStatus(
                fixture.first().sessionId(),
                SessionStatus.REVOKED
        );

        assertSessionStatus(
                fixture.second().sessionId(),
                SessionStatus.ACTIVE
        );

        assertSessionStatus(
                replacement.sessionId(),
                SessionStatus.ACTIVE
        );

        assertEquals(
                1,
                sessionRepository
                        .findById(replacement.sessionId())
                        .orElseThrow()
                        .getSessionSlot()
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );
    }


    @Test
    void replacesSelectedSecondSession() {

        Fixture fixture = createFixture();

        CreatedSession replacement =
                selectionService.completeSelection(
                        fixture.token(),
                        fixture.second().sessionId()
                );

        flushAndClear();

        assertSessionStatus(
                fixture.first().sessionId(),
                SessionStatus.ACTIVE
        );

        assertSessionStatus(
                fixture.second().sessionId(),
                SessionStatus.REVOKED
        );

        assertEquals(
                2,
                sessionRepository
                        .findById(replacement.sessionId())
                        .orElseThrow()
                        .getSessionSlot()
        );
    }


    @Test
    void revokesSelectedRefreshTokenOnly() {

        Fixture fixture = createFixture();

        CreatedSession replacement =
                selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                );

        flushAndClear();

        byte[] oldHash =
                tokenService.hashRefreshToken(
                        fixture.first().refreshToken()
                ).orElseThrow();

        assertEquals(
                RefreshTokenStatus.REVOKED,
                refreshTokenRepository
                        .findByTokenHash(oldHash)
                        .orElseThrow()
                        .getStatus()
        );

        assertTrue(
                refreshTokenRepository
                        .findActiveBySessionId(
                                fixture.second().sessionId()
                        )
                        .isPresent()
        );

        assertTrue(
                refreshTokenRepository
                        .findActiveBySessionId(
                                replacement.sessionId()
                        )
                        .isPresent()
        );
    }


    @Test
    void consumesChallengeAfterSuccessfulSelection() {

        Fixture fixture = createFixture();

        selectionService.completeSelection(
                fixture.token(),
                fixture.first().sessionId()
        );

        flushAndClear();

        SessionSelectionChallenge challenge =
                findChallenge(fixture.token());

        assertEquals(
                SessionSelectionChallengeStatus.CONSUMED,
                challenge.getStatus()
        );

        assertNotNull(challenge.getConsumedAt());
    }


    @Test
    void rejectsChallengeReuse() {

        Fixture fixture = createFixture();

        selectionService.completeSelection(
                fixture.token(),
                fixture.first().sessionId()
        );

        flushAndClear();

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> selectionService.completeSelection(
                                fixture.token(),
                                fixture.second().sessionId()
                        )
                );

        assertEquals(
                "INVALID_SESSION_SELECTION_TOKEN",
                exception.getCode()
        );
    }


    @Test
    void usesDeviceNameFromStoredChallenge() {

        Fixture fixture = createFixture();

        CreatedSession replacement =
                selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                );

        flushAndClear();

        assertEquals(
                "New Device",
                sessionRepository
                        .findById(replacement.sessionId())
                        .orElseThrow()
                        .getDeviceName()
        );
    }


    @Test
    void rejectsSessionBelongingToAnotherStaffIdentity() {

        Fixture fixture = createFixture();

        UUID otherIdentity = createStaff();

        CreatedSession other =
                creationService.createStaffSession(
                        otherIdentity,
                        2L,
                        "Other Staff Device"
                ).session();

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> selectionService.completeSelection(
                                fixture.token(),
                                other.sessionId()
                        )
                );

        assertEquals(
                "SESSION_SELECTION_UNAVAILABLE",
                exception.getCode()
        );
    }


    @Test
    void rejectsUnknownSelectedSession() {

        Fixture fixture = createFixture();

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> selectionService.completeSelection(
                                fixture.token(),
                                UUID.randomUUID()
                        )
                );

        assertEquals(
                "SESSION_SELECTION_UNAVAILABLE",
                exception.getCode()
        );
    }


    @Test
    void rejectsMissingSelectedSession() {

        Fixture fixture = createFixture();

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> selectionService.completeSelection(
                                fixture.token(),
                                null
                        )
                );

        assertEquals(
                "SESSION_SELECTION_REQUIRED",
                exception.getCode()
        );
    }


    @Test
    void rejectsRefreshTokenForSessionSelection() {

        Fixture fixture = createFixture();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.first().refreshToken(),
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void rejectsUnknownChallengeToken() {

        Fixture fixture = createFixture();

        String unknownToken =
                tokenService.generateSessionSelectionToken()
                        .tokenValue();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        unknownToken,
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void rejectsExpiredChallenge() {

        Fixture fixture = createFixture();

        UUID challengeId =
                findChallenge(fixture.token()).getId();

        jdbcTemplate.update(
                """
                UPDATE auth_session_selection_challenges
                SET created_at = CURRENT_TIMESTAMP
                                    - INTERVAL '10 minutes',
                    expires_at = CURRENT_TIMESTAMP
                                    - INTERVAL '5 minutes'
                WHERE id = ?
                """,
                challengeId
        );

        entityManager.clear();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void rejectsChallengeAfterCredentialVersionChanges() {

        Fixture fixture = createFixture();

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(
                                fixture.identityId()
                        )
                        .orElseThrow();

        credential.changePassword(
                "new-test-password-hash",
                Instant.now()
        );

        flushAndClear();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void rejectsChallengeAfterPasswordReset() {

        Fixture fixture = createFixture();

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(
                                fixture.identityId()
                        )
                        .orElseThrow();

        credential.resetTemporaryPassword(
                "reset-test-password-hash",
                Instant.now()
        );

        flushAndClear();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void rejectsChallengeAfterIdentityDisabled() {

        Fixture fixture = createFixture();

        jdbcTemplate.update(
                """
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE id = ?
                """,
                fixture.identityId()
        );

        entityManager.clear();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void newChallengeRevokesPreviousChallenge() {

        Fixture fixture = createFixture();

        SessionCreationResult latest =
                creationService.createStaffSession(
                        fixture.identityId(),
                        2L,
                        "Another Device"
                );

        flushAndClear();

        assertEquals(
                SessionSelectionChallengeStatus.REVOKED,
                findChallenge(fixture.token()).getStatus()
        );

        assertEquals(
                SessionSelectionChallengeStatus.ACTIVE,
                findChallenge(
                        latest.selectionChallenge()
                                .sessionManagementToken()
                ).getStatus()
        );
    }


    @Test
    void cancellationPreservesExistingSessions() {

        Fixture fixture = createFixture();

        selectionService.cancelSelection(fixture.token());

        flushAndClear();

        assertEquals(
                SessionSelectionChallengeStatus.REVOKED,
                findChallenge(fixture.token()).getStatus()
        );

        assertSessionStatus(
                fixture.first().sessionId(),
                SessionStatus.ACTIVE
        );

        assertSessionStatus(
                fixture.second().sessionId(),
                SessionStatus.ACTIVE
        );

        assertEquals(
                2L,
                countActiveSessions(fixture.identityId())
        );
    }


    @Test
    void rejectsCancelledChallenge() {

        Fixture fixture = createFixture();

        selectionService.cancelSelection(fixture.token());

        flushAndClear();

        assertThrows(
                AveraException.class,
                () -> selectionService.completeSelection(
                        fixture.token(),
                        fixture.first().sessionId()
                )
        );
    }


    @Test
    void rejectsSelectedSessionThatWasAlreadyRevoked() {

        Fixture fixture = createFixture();

        AuthSession session =
                sessionRepository
                        .findByIdForUpdate(
                                fixture.first().sessionId()
                        )
                        .orElseThrow();

        Instant now = Instant.now();

        session.revoke(
                SessionRevocationReason.LOGOUT,
                now
        );

        refreshTokenRepository
                .findActiveBySessionIdForUpdate(
                        session.getId()
                )
                .ifPresent(token -> token.revoke(now));

        flushAndClear();

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> selectionService.completeSelection(
                                fixture.token(),
                                fixture.first().sessionId()
                        )
                );

        assertEquals(
                "SESSION_SELECTION_UNAVAILABLE",
                exception.getCode()
        );
    }


    @Test
    void normalStaffLoginInvalidatesOutstandingChallenge() {

        Fixture fixture = createFixture();

        AuthSession session =
                sessionRepository
                        .findByIdForUpdate(
                                fixture.first().sessionId()
                        )
                        .orElseThrow();

        Instant now = Instant.now();

        session.revoke(
                SessionRevocationReason.LOGOUT,
                now
        );

        refreshTokenRepository
                .findActiveBySessionIdForUpdate(
                        session.getId()
                )
                .ifPresent(token -> token.revoke(now));

        flushAndClear();

        SessionCreationResult result =
                creationService.createStaffSession(
                        fixture.identityId(),
                        2L,
                        "Normal Login"
                );

        assertTrue(result.isSessionCreated());

        flushAndClear();

        assertEquals(
                SessionSelectionChallengeStatus.REVOKED,
                findChallenge(fixture.token()).getStatus()
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private Fixture createFixture() {

        UUID identityId = createStaff();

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

        SessionCreationResult result =
                creationService.createStaffSession(
                        identityId,
                        2L,
                        "New Device"
                );

        return new Fixture(
                identityId,
                first,
                second,
                result
        );
    }


    private UUID createStaff() {

        Instant now = Instant.now();

        AuthIdentity identity =
                AuthIdentity.createStaff(
                        null,
                        "selection-" + UUID.randomUUID()
                                + "@example.test",
                        now
                );

        identity.activateAfterPasswordChange(now);

        identity =
                identityRepository.saveAndFlush(identity);

        PasswordCredential credential =
                PasswordCredential.createTemporaryCredential(
                        identity.getId(),
                        "test-temporary-hash",
                        now
                );

        credential.changePassword(
                "test-permanent-hash",
                now
        );

        credentialRepository.saveAndFlush(credential);

        return identity.getId();
    }


    private SessionSelectionChallenge findChallenge(
            String rawToken
    ) {

        byte[] hash =
                tokenService.hashSessionSelectionToken(rawToken)
                        .orElseThrow();

        return challengeRepository
                .findByTokenHash(hash)
                .orElseThrow();
    }


    private long countActiveSessions(UUID identityId) {

        return sessionRepository
                .countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                );
    }


    private void assertSessionStatus(
            UUID sessionId,
            SessionStatus expected
    ) {

        assertEquals(
                expected,
                sessionRepository.findById(sessionId)
                        .orElseThrow()
                        .getStatus()
        );
    }


    private void flushAndClear() {

        entityManager.flush();

        entityManager.clear();
    }


    private record Fixture(

            UUID identityId,

            CreatedSession first,

            CreatedSession second,

            SessionCreationResult result

    ) {

        String token() {

            return result.selectionChallenge()
                    .sessionManagementToken();
        }
    }
}