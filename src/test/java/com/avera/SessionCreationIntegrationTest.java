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
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class SessionCreationIntegrationTest {

    @Autowired
    private SessionCreationService sessionCreationService;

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
    void verifyTestDatabase() {

        assertEquals(
                "avera_test",
                jdbcTemplate.queryForObject(
                        "SELECT current_database()",
                        String.class
                )
        );
    }


    // ========================================================
    // CUSTOMER SESSION CREATION
    // ========================================================

    @Test
    void createsFirstCustomerSession() {

        UUID identityId = createCustomer();

        SessionCreationResult result =
                sessionCreationService.createCustomerSession(
                        identityId,
                        "Customer Mobile"
                );

        assertTrue(result.isSessionCreated());

        CreatedSession created = result.session();

        assertEquals(identityId, created.identityId());

        assertEquals(
                IdentityType.CUSTOMER,
                created.identityType()
        );

        flushAndClear();

        AuthSession persisted =
                sessionRepository
                        .findById(created.sessionId())
                        .orElseThrow();

        assertEquals(1, persisted.getSessionSlot());

        assertEquals(
                SessionStatus.ACTIVE,
                persisted.getStatus()
        );

        assertEquals(
                "Customer Mobile",
                persisted.getDeviceName()
        );
    }


    @Test
    void appliesCustomerSessionTimeouts() {

        UUID identityId = createCustomer();

        CreatedSession session =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Customer Mobile"
                        )
                        .session();

        assertEquals(
                Duration.ofDays(90),
                Duration.between(
                        session.createdAt(),
                        session.idleExpiresAt()
                )
        );

        assertEquals(
                Duration.ofDays(180),
                Duration.between(
                        session.createdAt(),
                        session.absoluteExpiresAt()
                )
        );
    }


    @Test
    void persistsOnlyRefreshTokenHash() {

        UUID identityId = createCustomer();

        CreatedSession session =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                null
                        )
                        .session();

        byte[] expectedHash =
                tokenService
                        .hashRefreshToken(session.refreshToken())
                        .orElseThrow();

        flushAndClear();

        RefreshToken persisted =
                refreshTokenRepository
                        .findByTokenHash(expectedHash)
                        .orElseThrow();

        assertEquals(
                session.sessionId(),
                persisted.getSessionId()
        );

        assertArrayEquals(
                expectedHash,
                persisted.getTokenHash()
        );

        assertEquals(
                RefreshTokenStatus.ACTIVE,
                persisted.getStatus()
        );

        assertEquals(
                session.idleExpiresAt(),
                persisted.getExpiresAt()
        );
    }


    @Test
    void replacesPreviousCustomerSession() {

        UUID identityId = createCustomer();

        CreatedSession first =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Device A"
                        )
                        .session();

        CreatedSession second =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Device B"
                        )
                        .session();

        flushAndClear();

        AuthSession previous =
                sessionRepository
                        .findById(first.sessionId())
                        .orElseThrow();

        AuthSession current =
                sessionRepository
                        .findById(second.sessionId())
                        .orElseThrow();

        assertNotEquals(
                first.sessionId(),
                second.sessionId()
        );

        assertEquals(
                SessionStatus.REVOKED,
                previous.getStatus()
        );

        assertEquals(
                SessionRevocationReason.SESSION_REPLACED,
                previous.getRevocationReason()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                current.getStatus()
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );
    }


    @Test
    void revokesPreviousCustomerRefreshToken() {

        UUID identityId = createCustomer();

        CreatedSession first =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Device A"
                        )
                        .session();

        byte[] firstHash =
                tokenService
                        .hashRefreshToken(first.refreshToken())
                        .orElseThrow();

        CreatedSession second =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "Device B"
                        )
                        .session();

        flushAndClear();

        RefreshToken previous =
                refreshTokenRepository
                        .findByTokenHash(firstHash)
                        .orElseThrow();

        assertEquals(
                RefreshTokenStatus.REVOKED,
                previous.getStatus()
        );

        assertNotNull(previous.getRevokedAt());

        assertTrue(
                refreshTokenRepository
                        .findActiveBySessionId(
                                first.sessionId()
                        )
                        .isEmpty()
        );

        assertTrue(
                refreshTokenRepository
                        .findActiveBySessionId(
                                second.sessionId()
                        )
                        .isPresent()
        );
    }


    @Test
    void repeatedCustomerLoginMaintainsOneActiveSession() {

        UUID identityId = createCustomer();

        for (int i = 0; i < 5; i++) {

            sessionCreationService.createCustomerSession(
                    identityId,
                    "Device " + i
            );
        }

        flushAndClear();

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
    }


    @Test
    void customerLoginDoesNotRevokeAnotherIdentitySession() {

        UUID firstIdentity = createCustomer();

        UUID secondIdentity = createCustomer();

        CreatedSession first =
                sessionCreationService
                        .createCustomerSession(
                                firstIdentity,
                                "Device A"
                        )
                        .session();

        sessionCreationService.createCustomerSession(
                secondIdentity,
                "Device B"
        );

        sessionCreationService.createCustomerSession(
                secondIdentity,
                "Device C"
        );

        flushAndClear();

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(first.sessionId())
                        .orElseThrow()
                        .getStatus()
        );
    }


    // ========================================================
    // STAFF SESSION CREATION
    // ========================================================

    @Test
    void createsFirstStaffSessionInSlotOne() {

        UUID identityId = createStaff(false);

        CreatedSession session =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "Office Desktop"
                        )
                        .session();

        flushAndClear();

        AuthSession persisted =
                sessionRepository
                        .findById(session.sessionId())
                        .orElseThrow();

        assertEquals(1, persisted.getSessionSlot());

        assertEquals(
                IdentityType.STAFF,
                persisted.getIdentityType()
        );
    }


    @Test
    void createsSecondStaffSessionInSlotTwo() {

        UUID identityId = createStaff(false);

        sessionCreationService.createStaffSession(
                identityId,
                2L,
                "Office Desktop"
        );

        CreatedSession second =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "Personal Mobile"
                        )
                        .session();

        flushAndClear();

        assertEquals(
                2,
                sessionRepository
                        .findById(second.sessionId())
                        .orElseThrow()
                        .getSessionSlot()
        );

        assertEquals(
                2L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );
    }


    @Test
    void appliesStaffSessionTimeouts() {

        UUID identityId = createStaff(false);

        CreatedSession session =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                null
                        )
                        .session();

        assertEquals(
                Duration.ofHours(12),
                Duration.between(
                        session.createdAt(),
                        session.idleExpiresAt()
                )
        );

        assertEquals(
                Duration.ofDays(7),
                Duration.between(
                        session.createdAt(),
                        session.absoluteExpiresAt()
                )
        );
    }


    @Test
    void rejectsThirdStaffSessionWithLimitResult() {

        UUID identityId = createStaff(false);

        sessionCreationService.createStaffSession(
                identityId,
                2L,
                "Device A"
        );

        sessionCreationService.createStaffSession(
                identityId,
                2L,
                "Device B"
        );

        SessionCreationResult result =
                sessionCreationService.createStaffSession(
                        identityId,
                        2L,
                        "Device C"
                );

        assertTrue(result.isSessionLimitReached());

        assertNull(result.session());

        assertEquals(2, result.activeSessions().size());

        assertEquals(
                "Device A",
                result.activeSessions().get(0).deviceName()
        );

        assertEquals(
                "Device B",
                result.activeSessions().get(1).deviceName()
        );
    }


    @Test
    void thirdStaffLoginPreservesExistingSessionsAndTokens() {

        UUID identityId = createStaff(false);

        CreatedSession first =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "Device A"
                        )
                        .session();

        CreatedSession second =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "Device B"
                        )
                        .session();

        sessionCreationService.createStaffSession(
                identityId,
                2L,
                "Device C"
        );

        flushAndClear();

        for (CreatedSession session :
                List.of(first, second)) {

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
                jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*)
                        FROM auth_refresh_tokens t
                        JOIN auth_sessions s
                            ON s.id = t.session_id
                        WHERE s.identity_id = ?
                        """,
                        Long.class,
                        identityId
                )
        );
    }


    // ========================================================
    // EXPIRED SESSION HANDLING
    // ========================================================

    @Test
    void expiredCustomerSessionIsExpiredInsteadOfRevoked() {

        UUID identityId = createCustomer();

        AuthSession oldSession =
                createExpiredSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        1
                );

        sessionCreationService.createCustomerSession(
                identityId,
                "New Device"
        );

        flushAndClear();

        assertEquals(
                SessionStatus.EXPIRED,
                sessionRepository
                        .findById(oldSession.getId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );
    }


    @Test
    void expiredStaffSessionReleasesItsSlot() {

        UUID identityId = createStaff(false);

        AuthSession expired =
                createExpiredSession(
                        identityId,
                        IdentityType.STAFF,
                        1
                );

        AuthSession active =
                createExistingStaffSession(
                        identityId,
                        2
                );

        CreatedSession replacement =
                sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                "New Device"
                        )
                        .session();

        flushAndClear();

        assertEquals(
                SessionStatus.EXPIRED,
                sessionRepository
                        .findById(expired.getId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                SessionStatus.ACTIVE,
                sessionRepository
                        .findById(active.getId())
                        .orElseThrow()
                        .getStatus()
        );

        assertEquals(
                1,
                sessionRepository
                        .findById(replacement.sessionId())
                        .orElseThrow()
                        .getSessionSlot()
        );
    }


    @Test
    void expiresRefreshTokenOfExpiredSession() {

        UUID identityId = createCustomer();

        AuthSession expired =
                createExpiredSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        1
                );

        GeneratedSessionToken generated =
                tokenService.generateRefreshToken();

        RefreshToken token =
                refreshTokenRepository.saveAndFlush(
                        RefreshToken.create(
                                expired.getId(),
                                generated.tokenHash(),
                                expired.getCreatedAt(),
                                expired.getIdleExpiresAt()
                        )
                );

        sessionCreationService.createCustomerSession(
                identityId,
                "New Device"
        );

        flushAndClear();

        assertEquals(
                RefreshTokenStatus.EXPIRED,
                refreshTokenRepository
                        .findById(token.getId())
                        .orElseThrow()
                        .getStatus()
        );
    }


    // ========================================================
    // AUTHENTICATION ELIGIBILITY
    // ========================================================

    @Test
    void rejectsUnknownIdentity() {

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> sessionCreationService
                                .createCustomerSession(
                                        UUID.randomUUID(),
                                        null
                                )
                );

        assertEquals(
                "INVALID_CREDENTIALS",
                exception.getCode()
        );
    }


    @Test
    void rejectsDisabledCustomer() {

        UUID identityId = createCustomer();

        jdbcTemplate.update(
                """
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE id = ?
                """,
                identityId
        );

        entityManager.clear();

        assertThrows(
                AveraException.class,
                () -> sessionCreationService
                        .createCustomerSession(
                                identityId,
                                null
                        )
        );
    }


    @Test
    void rejectsStaffIdentityForCustomerSession() {

        UUID identityId = createStaff(false);

        assertThrows(
                AveraException.class,
                () -> sessionCreationService
                        .createCustomerSession(
                                identityId,
                                null
                        )
        );
    }


    @Test
    void rejectsCustomerIdentityForStaffSession() {

        UUID identityId = createCustomer();

        assertThrows(
                AveraException.class,
                () -> sessionCreationService
                        .createStaffSession(
                                identityId,
                                1L,
                                null
                        )
        );
    }


    @Test
    void rejectsStaffRequiringPasswordChange() {

        UUID identityId = createStaff(true);

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> sessionCreationService
                                .createStaffSession(
                                        identityId,
                                        1L,
                                        null
                                )
                );

        assertEquals(
                "PASSWORD_CHANGE_REQUIRED",
                exception.getCode()
        );
    }


    @Test
    void rejectsOutdatedVerifiedCredentialVersion() {

        UUID identityId = createStaff(false);

        AveraException exception =
                assertThrows(
                        AveraException.class,
                        () -> sessionCreationService
                                .createStaffSession(
                                        identityId,
                                        1L,
                                        null
                                )
                );

        assertEquals(
                "INVALID_CREDENTIALS",
                exception.getCode()
        );
    }


    @Test
    void rejectsDisabledStaff() {

        UUID identityId = createStaff(false);

        jdbcTemplate.update(
                """
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE id = ?
                """,
                identityId
        );

        entityManager.clear();

        assertThrows(
                AveraException.class,
                () -> sessionCreationService
                        .createStaffSession(
                                identityId,
                                2L,
                                null
                        )
        );
    }


    @Test
    void rejectsPendingStaff() {

        AuthIdentity identity =
                identityRepository.saveAndFlush(
                        AuthIdentity.createStaff(
                                null,
                                randomEmail(),
                                Instant.now()
                        )
                );

        assertThrows(
                AveraException.class,
                () -> sessionCreationService
                        .createStaffSession(
                                identity.getId(),
                                1L,
                                null
                        )
        );
    }


    // ========================================================
    // DEVICE NAME VALIDATION
    // ========================================================

    @Test
    void normalizesDeviceName() {

        UUID identityId = createCustomer();

        CreatedSession session =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                "  Customer Mobile  "
                        )
                        .session();

        flushAndClear();

        assertEquals(
                "Customer Mobile",
                sessionRepository
                        .findById(session.sessionId())
                        .orElseThrow()
                        .getDeviceName()
        );
    }


    @Test
    void allowsMissingDeviceName() {

        UUID identityId = createCustomer();

        CreatedSession session =
                sessionCreationService
                        .createCustomerSession(
                                identityId,
                                null
                        )
                        .session();

        flushAndClear();

        assertNull(
                sessionRepository
                        .findById(session.sessionId())
                        .orElseThrow()
                        .getDeviceName()
        );
    }


    @Test
    void rejectsInvalidDeviceNames() {

        UUID identityId = createCustomer();

        for (String name : new String[]{
                "   ",
                "x".repeat(151),
                "Device\nName"
        }) {

            AveraException exception =
                    assertThrows(
                            AveraException.class,
                            () -> sessionCreationService
                                    .createCustomerSession(
                                            identityId,
                                            name
                                    )
                    );

            assertEquals(
                    "INVALID_DEVICE_NAME",
                    exception.getCode()
            );
        }
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private UUID createCustomer() {

        String mobile = "+199" + "%012d".formatted(
                ThreadLocalRandom.current()
                        .nextLong(1_000_000_000_000L)
        );

        return identityRepository.saveAndFlush(
                AuthIdentity.createVerifiedCustomer(
                        mobile,
                        Instant.now()
                )
        ).getId();
    }


    private UUID createStaff(boolean mustChangePassword) {

        Instant now = Instant.now();

        AuthIdentity identity =
                AuthIdentity.createStaff(
                        null,
                        randomEmail(),
                        now
                );

        identity.activateAfterPasswordChange(now);

        identity =
                identityRepository.saveAndFlush(identity);

        PasswordCredential credential =
                PasswordCredential.createTemporaryCredential(
                        identity.getId(),
                        "test-temporary-password-hash",
                        now
                );

        if (!mustChangePassword) {

            credential.changePassword(
                    "test-permanent-password-hash",
                    now
            );
        }

        credentialRepository.saveAndFlush(credential);

        return identity.getId();
    }


    private AuthSession createExpiredSession(
            UUID identityId,
            IdentityType identityType,
            int slot
    ) {

        Instant createdAt =
                Instant.now().minusSeconds(7200);

        return sessionRepository.saveAndFlush(
                AuthSession.create(
                        identityId,
                        identityType,
                        slot,
                        "Expired Device",
                        createdAt,
                        createdAt.plusSeconds(3600),
                        createdAt.plusSeconds(86400)
                )
        );
    }


    private AuthSession createExistingStaffSession(
            UUID identityId,
            int slot
    ) {

        Instant now =
                Instant.now().minusSeconds(60);

        return sessionRepository.saveAndFlush(
                AuthSession.create(
                        identityId,
                        IdentityType.STAFF,
                        slot,
                        "Existing Device",
                        now,
                        now.plusSeconds(43200),
                        now.plusSeconds(604800)
                )
        );
    }


    private String randomEmail() {

        return "session-" + UUID.randomUUID()
                + "@example.test";
    }


    private void flushAndClear() {

        entityManager.flush();

        entityManager.clear();
    }
}