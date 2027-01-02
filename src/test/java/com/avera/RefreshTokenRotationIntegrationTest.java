package com.avera;

import com.avera.auth.api.IdentityType;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class RefreshTokenRotationIntegrationTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    @MockitoBean(name = "otpClock")
    private Clock clock;

    @Autowired
    private SessionCreationService creationService;

    @Autowired
    private RefreshTokenTransactionService transactionService;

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
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private EntityManager entityManager;


    @BeforeEach
    void setUp() {

        assertEquals(
                "avera_test",
                jdbcTemplate.queryForObject(
                        "SELECT current_database()",
                        String.class
                )
        );

        when(clock.getZone()).thenReturn(ZoneOffset.UTC);

        setTime(NOW);
    }


    // ========================================================
    // SUCCESSFUL ROTATION
    // ========================================================

    @Test
    void rotatesCustomerRefreshToken() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        RefreshSessionResult result =
                rotate(original.refreshToken());

        assertEquals(
                original.sessionId(),
                result.sessionId()
        );

        assertEquals(
                original.identityId(),
                result.identityId()
        );

        assertEquals(
                IdentityType.CUSTOMER,
                result.identityType()
        );

        assertNotEquals(
                original.refreshToken(),
                result.refreshToken()
        );
    }


    @Test
    void rotatesStaffRefreshToken() {

        CreatedSession original = createStaffSession();

        setTime(NOW.plusSeconds(60));

        RefreshSessionResult result =
                rotate(original.refreshToken());

        assertEquals(
                IdentityType.STAFF,
                result.identityType()
        );

        assertEquals(
                original.sessionId(),
                result.sessionId()
        );

        assertNotEquals(
                original.refreshToken(),
                result.refreshToken()
        );
    }


    @Test
    void marksOriginalTokenConsumed() {

        CreatedSession original = createCustomerSession();

        Instant refreshTime = NOW.plusSeconds(60);

        setTime(refreshTime);

        rotate(original.refreshToken());

        flushAndClear();

        RefreshToken oldToken =
                findToken(original.refreshToken());

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                oldToken.getStatus()
        );

        assertEquals(
                refreshTime,
                oldToken.getConsumedAt()
        );
    }


    @Test
    void persistsReplacementTokenHash() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        RefreshSessionResult result =
                rotate(original.refreshToken());

        flushAndClear();

        RefreshToken replacement =
                findToken(result.refreshToken());

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                replacement.getStatus()
        );

        assertEquals(
                original.sessionId(),
                replacement.getSessionId()
        );

        assertArrayEquals(
                tokenService.hashRefreshToken(
                        result.refreshToken()
                ).orElseThrow(),
                replacement.getTokenHash()
        );
    }


    @Test
    void linksConsumedTokenToReplacement() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        RefreshSessionResult result =
                rotate(original.refreshToken());

        flushAndClear();

        RefreshToken consumed =
                findToken(original.refreshToken());

        RefreshToken replacement =
                findToken(result.refreshToken());

        assertEquals(
                replacement.getId(),
                consumed.getReplacedByTokenId()
        );
    }


    @Test
    void maintainsOneActiveRefreshToken() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        rotate(original.refreshToken());

        flushAndClear();

        assertEquals(
                1L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "CONSUMED")
        );
    }


    @Test
    void rotationDoesNotCreateNewSession() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        rotate(original.refreshToken());

        flushAndClear();

        assertEquals(
                1L,
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_sessions
                        WHERE identity_id = ?
                        """,
                        Long.class,
                        original.identityId()
                )
        );
    }


    @Test
    void supportsMultipleSequentialRotations() {

        CreatedSession original = createCustomerSession();

        String currentToken = original.refreshToken();

        for (int i = 1; i <= 5; i++) {

            setTime(NOW.plusSeconds(i * 60L));

            RefreshSessionResult result =
                    rotate(currentToken);

            currentToken = result.refreshToken();

            assertEquals(
                    original.sessionId(),
                    result.sessionId()
            );
        }

        flushAndClear();

        assertEquals(
                5L,
                countTokens(original.sessionId(), "CONSUMED")
        );

        assertEquals(
                1L,
                countTokens(original.sessionId(), "ACTIVE")
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(currentToken).getStatus()
        );
    }


    // ========================================================
    // SESSION TIMEOUTS
    // ========================================================

    @Test
    void extendsCustomerInactivityDeadline() {

        CreatedSession original = createCustomerSession();

        Instant refreshTime =
                NOW.plus(Duration.ofDays(30));

        setTime(refreshTime);

        RefreshSessionResult result =
                rotate(original.refreshToken());

        assertEquals(
                refreshTime.plus(Duration.ofDays(90)),
                result.idleExpiresAt()
        );
    }


    @Test
    void extendsStaffInactivityDeadline() {

        CreatedSession original = createStaffSession();

        Instant refreshTime =
                NOW.plus(Duration.ofHours(6));

        setTime(refreshTime);

        RefreshSessionResult result =
                rotate(original.refreshToken());

        assertEquals(
                refreshTime.plus(Duration.ofHours(12)),
                result.idleExpiresAt()
        );
    }


    @Test
    void preservesAbsoluteSessionExpiry() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plus(Duration.ofDays(30)));

        RefreshSessionResult result =
                rotate(original.refreshToken());

        assertEquals(
                original.absoluteExpiresAt(),
                result.absoluteExpiresAt()
        );
    }


    @Test
    void capsCustomerIdleExpiryAtAbsoluteExpiry() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plus(Duration.ofDays(80)));

        RefreshSessionResult first =
                rotate(original.refreshToken());

        setTime(NOW.plus(Duration.ofDays(160)));

        RefreshSessionResult second =
                rotate(first.refreshToken());

        assertEquals(
                NOW.plus(Duration.ofDays(180)),
                second.idleExpiresAt()
        );

        assertEquals(
                second.absoluteExpiresAt(),
                second.idleExpiresAt()
        );
    }


    @Test
    void capsStaffIdleExpiryAtAbsoluteExpiry() {

        CreatedSession original = createStaffSession();

        String currentToken = original.refreshToken();

        RefreshSessionResult result = null;

        for (int hour = 11; hour <= 165; hour += 11) {

            setTime(NOW.plus(Duration.ofHours(hour)));

            result = rotate(currentToken);

            currentToken = result.refreshToken();
        }

        assertNotNull(result);

        assertEquals(
                NOW.plus(Duration.ofDays(7)),
                result.idleExpiresAt()
        );

        assertEquals(
                result.absoluteExpiresAt(),
                result.idleExpiresAt()
        );
    }


    @Test
    void updatesSessionLastRefreshedAt() {

        CreatedSession original = createCustomerSession();

        Instant refreshTime =
                NOW.plusSeconds(3600);

        setTime(refreshTime);

        rotate(original.refreshToken());

        flushAndClear();

        AuthSession persisted =
                sessionRepository
                        .findById(original.sessionId())
                        .orElseThrow();

        assertEquals(
                refreshTime,
                persisted.getLastRefreshedAt()
        );

        assertEquals(
                NOW,
                persisted.getCreatedAt()
        );
    }


    @Test
    void replacementTokenExpiresAtSessionIdleDeadline() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        RefreshSessionResult result =
                rotate(original.refreshToken());

        flushAndClear();

        RefreshToken replacement =
                findToken(result.refreshToken());

        assertEquals(
                result.idleExpiresAt(),
                replacement.getExpiresAt()
        );
    }


    // ========================================================
    // INVALID TOKEN REJECTION
    // ========================================================

    @Test
    void rejectsNullRefreshToken() {

        assertInvalidRefresh(null);
    }


    @Test
    void rejectsMalformedRefreshToken() {

        assertInvalidRefresh("invalid-token");
    }


    @Test
    void rejectsSessionSelectionToken() {

        String selectionToken =
                tokenService
                        .generateSessionSelectionToken()
                        .tokenValue();

        assertInvalidRefresh(selectionToken);
    }


    @Test
    void rejectsUnknownRefreshToken() {

        String unknownToken =
                tokenService
                        .generateRefreshToken()
                        .tokenValue();

        assertInvalidRefresh(unknownToken);
    }


    @Test
    void rejectsConsumedRefreshToken() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        RefreshSessionResult replacement =
                rotate(original.refreshToken());

        flushAndClear();

        assertInvalidRefresh(original.refreshToken());

        flushAndClear();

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
                RefreshTokenStatus.REVOKED,
                findToken(replacement.refreshToken())
                        .getStatus()
        );
    }


    @Test
    void rejectsRevokedRefreshToken() {

        CreatedSession original = createCustomerSession();

        RefreshToken token =
                findToken(original.refreshToken());

        token.revoke(NOW.plusSeconds(60));

        flushAndClear();

        setTime(NOW.plusSeconds(120));

        assertInvalidRefresh(original.refreshToken());
    }


    @Test
    void rejectsExpiredRefreshToken() {

        CreatedSession original = createCustomerSession();

        jdbcTemplate.update(
                """
                UPDATE auth_refresh_tokens
                SET expires_at = ?
                WHERE session_id = ?
                """,
                java.sql.Timestamp.from(NOW.plusSeconds(60)),
                original.sessionId()
        );

        entityManager.clear();

        setTime(NOW.plusSeconds(60));

        assertInvalidRefresh(original.refreshToken());
    }


    // ========================================================
    // SESSION ELIGIBILITY
    // ========================================================

    @Test
    void rejectsRevokedSession() {

        CreatedSession original = createCustomerSession();

        AuthSession session =
                sessionRepository
                        .findByIdForUpdate(original.sessionId())
                        .orElseThrow();

        session.revoke(
                SessionRevocationReason.LOGOUT,
                NOW.plusSeconds(60)
        );

        flushAndClear();

        setTime(NOW.plusSeconds(120));

        assertInvalidRefresh(original.refreshToken());
    }


    @Test
    void rejectsCustomerAtIdleExpiryBoundary() {

        CreatedSession original = createCustomerSession();

        setTime(original.idleExpiresAt());

        assertInvalidRefresh(original.refreshToken());
    }


    @Test
    void rejectsStaffAtIdleExpiryBoundary() {

        CreatedSession original = createStaffSession();

        setTime(original.idleExpiresAt());

        assertInvalidRefresh(original.refreshToken());
    }


    @Test
    void rejectsSessionAtAbsoluteExpiryBoundary() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plus(Duration.ofDays(80)));

        RefreshSessionResult first =
                rotate(original.refreshToken());

        setTime(NOW.plus(Duration.ofDays(160)));

        RefreshSessionResult second =
                rotate(first.refreshToken());

        setTime(original.absoluteExpiresAt());

        assertInvalidRefresh(second.refreshToken());
    }


    @Test
    void rejectsRefreshTokenFromReplacedCustomerSession() {

        CreatedSession original = createCustomerSession();

        setTime(NOW.plusSeconds(60));

        creationService.createCustomerSession(
                original.identityId(),
                "Replacement Device"
        );

        flushAndClear();

        assertInvalidRefresh(original.refreshToken());
    }


    // ========================================================
    // IDENTITY ELIGIBILITY
    // ========================================================

    @Test
    void rejectsDisabledCustomer() {

        CreatedSession original = createCustomerSession();

        disableIdentity(original.identityId());

        assertInvalidRefresh(original.refreshToken());
    }


    @Test
    void rejectsDisabledStaff() {

        CreatedSession original = createStaffSession();

        disableIdentity(original.identityId());

        assertInvalidRefresh(original.refreshToken());
    }


    @Test
    void rejectsStaffAfterPasswordReset() {

        CreatedSession original = createStaffSession();

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(
                                original.identityId()
                        )
                        .orElseThrow();

        credential.resetTemporaryPassword(
                "reset-test-password-hash",
                NOW.plusSeconds(60)
        );

        flushAndClear();

        setTime(NOW.plusSeconds(120));

        assertInvalidRefresh(original.refreshToken());
    }


    // ========================================================
    // SESSION ISOLATION
    // ========================================================

    @Test
    void rotatingOneStaffSessionPreservesOtherSession() {

        CreatedSession first = createStaffSession();

        CreatedSession second =
                creationService.createStaffSession(
                        first.identityId(),
                        2L,
                        "Second Device"
                ).session();

        setTime(NOW.plusSeconds(60));

        rotate(first.refreshToken());

        flushAndClear();

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                findToken(second.refreshToken()).getStatus()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(second.sessionId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                2L,
                sessionRepository.countByIdentityIdAndStatus(
                        first.identityId(),
                        SessionStatus.ACTIVE
                )
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private CreatedSession createCustomerSession() {

        String mobile = "+199" + "%012d".formatted(
                ThreadLocalRandom.current()
                        .nextLong(1_000_000_000_000L)
        );

        AuthIdentity identity =
                identityRepository.saveAndFlush(
                        AuthIdentity.createVerifiedCustomer(
                                mobile,
                                NOW
                        )
                );

        return creationService.createCustomerSession(
                identity.getId(),
                "Customer Device"
        ).session();
    }


    private CreatedSession createStaffSession() {

        AuthIdentity identity =
                AuthIdentity.createStaff(
                        null,
                        "refresh-" + UUID.randomUUID()
                                + "@example.test",
                        NOW
                );

        identity.activateAfterPasswordChange(NOW);

        identity =
                identityRepository.saveAndFlush(identity);

        PasswordCredential credential =
                PasswordCredential.createTemporaryCredential(
                        identity.getId(),
                        "test-temporary-hash",
                        NOW
                );

        credential.changePassword(
                "test-permanent-hash",
                NOW
        );

        credentialRepository.saveAndFlush(credential);

        return creationService.createStaffSession(
                identity.getId(),
                2L,
                "Staff Device"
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


    private void assertInvalidRefresh(String rawToken) {

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> rotate(rawToken)
                );

        assertEquals(
                "INVALID_REFRESH_TOKEN",
                exception.getCode()
        );

        assertEquals(
                AveraException.Kind.UNAUTHORIZED,
                exception.getKind()
        );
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


    private void disableIdentity(UUID identityId) {

        jdbcTemplate.update(
                """
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE id = ?
                """,
                identityId
        );

        entityManager.clear();
    }


    private void setTime(Instant instant) {

        when(clock.instant()).thenReturn(instant);

        when(clock.millis()).thenReturn(
                instant.toEpochMilli()
        );
    }

    private RefreshSessionResult rotate(String rawToken) {

        RefreshRotationOutcome outcome =
                transactionService.execute(rawToken);

        if (outcome.isReuseDetected()) {

            throw new AveraException(
                    AveraException.Kind.UNAUTHORIZED,
                    "INVALID_REFRESH_TOKEN",
                    "Invalid or expired refresh token."
            );
        }

        return outcome.result();
    }


    private void flushAndClear() {

        entityManager.flush();

        entityManager.clear();
    }
}