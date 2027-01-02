package com.avera;

import com.avera.auth.api.IdentityType;
import com.avera.auth.internal.entity.*;
import com.avera.auth.internal.repository.*;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class AuthSessionRepositoryIntegrationTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final SecureRandom RANDOM =
            new SecureRandom();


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


    // ========================================================
    // SESSION PERSISTENCE
    // ========================================================

    @Test
    void persistsAndRetrievesCustomerSession() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        UUID sessionId = session.getId();

        flushAndClear();

        AuthSession persisted = sessionRepository
                .findById(sessionId)
                .orElseThrow();

        assertEquals(identityId, persisted.getIdentityId());
        assertEquals(IdentityType.CUSTOMER, persisted.getIdentityType());
        assertEquals(SessionStatus.ACTIVE, persisted.getStatus());
        assertEquals(1, persisted.getSessionSlot());
        assertEquals("Test Device", persisted.getDeviceName());
        assertEquals(NOW, persisted.getCreatedAt());

        assertEquals(
                NOW.plus(90, ChronoUnit.DAYS),
                persisted.getIdleExpiresAt()
        );

        assertEquals(
                NOW.plus(180, ChronoUnit.DAYS),
                persisted.getAbsoluteExpiresAt()
        );
    }


    @Test
    void restrictsSessionLookupByIdentity() {

        UUID ownerId = createCustomer();

        UUID otherId = createCustomer();

        AuthSession session = createSession(
                ownerId,
                IdentityType.CUSTOMER,
                1
        );

        flushAndClear();

        assertTrue(
                sessionRepository.findByIdAndIdentityId(
                        session.getId(),
                        ownerId
                ).isPresent()
        );

        assertTrue(
                sessionRepository.findByIdAndIdentityId(
                        session.getId(),
                        otherId
                ).isEmpty()
        );
    }


    @Test
    void retrievesStaffSessionsInSlotOrder() {

        UUID identityId = createStaff();

        createSession(identityId, IdentityType.STAFF, 2);

        createSession(identityId, IdentityType.STAFF, 1);

        flushAndClear();

        List<AuthSession> sessions =
                sessionRepository
                        .findByIdentityIdAndStatusOrderBySessionSlotAsc(
                                identityId,
                                SessionStatus.ACTIVE
                        );

        assertEquals(2, sessions.size());
        assertEquals(1, sessions.get(0).getSessionSlot());
        assertEquals(2, sessions.get(1).getSessionSlot());
    }


    @Test
    void excludesExpiredSessionsFromUsableSessionQuery() {

        UUID identityId = createStaff();

        createSession(identityId, IdentityType.STAFF, 1);

        flushAndClear();

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );

        assertEquals(
                1,
                sessionRepository.findUsableSessions(
                        identityId,
                        SessionStatus.ACTIVE,
                        NOW
                ).size()
        );

        assertTrue(
                sessionRepository.findUsableSessions(
                        identityId,
                        SessionStatus.ACTIVE,
                        NOW.plus(12, ChronoUnit.HOURS)
                ).isEmpty()
        );
    }


    @Test
    void acquiresPessimisticSessionLock() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        flushAndClear();

        AuthSession locked = sessionRepository
                .findByIdForUpdate(session.getId())
                .orElseThrow();

        assertEquals(
                LockModeType.PESSIMISTIC_WRITE,
                entityManager.getLockMode(locked)
        );
    }


    @Test
    void locksAllActiveStaffSessions() {

        UUID identityId = createStaff();

        createSession(identityId, IdentityType.STAFF, 1);

        createSession(identityId, IdentityType.STAFF, 2);

        flushAndClear();

        List<AuthSession> sessions =
                sessionRepository.findByIdentityAndStatusForUpdate(
                        identityId,
                        SessionStatus.ACTIVE
                );

        assertEquals(2, sessions.size());

        for (AuthSession session : sessions) {

            assertEquals(
                    LockModeType.PESSIMISTIC_WRITE,
                    entityManager.getLockMode(session)
            );
        }
    }


    @Test
    void persistsSessionRevocationAndReplacement() {

        UUID identityId = createCustomer();

        AuthSession original = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        UUID originalId = original.getId();

        flushAndClear();

        AuthSession locked = sessionRepository
                .findByIdForUpdate(originalId)
                .orElseThrow();

        locked.revoke(
                SessionRevocationReason.SESSION_REPLACED,
                NOW.plusSeconds(60)
        );

        // Release the unique active slot before inserting.
        sessionRepository.flush();

        AuthSession replacement = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        flushAndClear();

        AuthSession revoked = sessionRepository
                .findById(originalId)
                .orElseThrow();

        assertEquals(SessionStatus.REVOKED, revoked.getStatus());

        assertEquals(
                SessionRevocationReason.SESSION_REPLACED,
                revoked.getRevocationReason()
        );

        assertNotEquals(originalId, replacement.getId());

        assertEquals(
                1L,
                sessionRepository.countByIdentityIdAndStatus(
                        identityId,
                        SessionStatus.ACTIVE
                )
        );
    }


    // ========================================================
    // REFRESH TOKEN PERSISTENCE
    // ========================================================

    @Test
    void persistsRefreshTokenAndFindsByBinaryHash() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        byte[] hash = randomHash();

        RefreshToken token = refreshTokenRepository.saveAndFlush(
                RefreshToken.create(
                        session.getId(),
                        hash,
                        NOW,
                        session.getIdleExpiresAt()
                )
        );

        flushAndClear();

        RefreshToken persisted = refreshTokenRepository
                .findByTokenHash(hash.clone())
                .orElseThrow();

        assertEquals(token.getId(), persisted.getId());
        assertEquals(session.getId(), persisted.getSessionId());
        assertArrayEquals(hash, persisted.getTokenHash());
        assertEquals(RefreshTokenStatus.ACTIVE, persisted.getStatus());
    }


    @Test
    void acquiresPessimisticRefreshTokenLock() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        RefreshToken token = createRefreshToken(session);

        flushAndClear();

        RefreshToken locked = refreshTokenRepository
                .findByIdForUpdate(token.getId())
                .orElseThrow();

        assertEquals(
                LockModeType.PESSIMISTIC_WRITE,
                entityManager.getLockMode(locked)
        );
    }


    @Test
    void findsAndLocksActiveRefreshToken() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        RefreshToken token = createRefreshToken(session);

        flushAndClear();

        assertEquals(
                token.getId(),
                refreshTokenRepository
                        .findActiveBySessionId(session.getId())
                        .orElseThrow()
                        .getId()
        );

        RefreshToken locked = refreshTokenRepository
                .findActiveBySessionIdForUpdate(session.getId())
                .orElseThrow();

        assertEquals(
                LockModeType.PESSIMISTIC_WRITE,
                entityManager.getLockMode(locked)
        );
    }


    @Test
    void persistsAtomicRefreshTokenRotation() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        RefreshToken original = createRefreshToken(session);

        UUID originalId = original.getId();

        byte[] originalHash = original.getTokenHash();

        flushAndClear();

        RefreshToken locked = refreshTokenRepository
                .findByIdForUpdate(originalId)
                .orElseThrow();

        Instant rotatedAt = NOW.plusSeconds(60);

        RefreshToken replacement = RefreshToken.create(
                session.getId(),
                randomHash(),
                rotatedAt,
                session.getIdleExpiresAt()
        );

        locked.consume(replacement, rotatedAt);

        // Important: update the old token before inserting the new one.
        refreshTokenRepository.flush();

        refreshTokenRepository.saveAndFlush(replacement);

        // Validate the deferred replacement foreign key.
        jdbcTemplate.execute("SET CONSTRAINTS ALL IMMEDIATE");

        flushAndClear();

        RefreshToken consumed = refreshTokenRepository
                .findByTokenHash(originalHash)
                .orElseThrow();

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                consumed.getStatus()
        );

        assertEquals(
                replacement.getId(),
                consumed.getReplacedByTokenId()
        );

        assertEquals(rotatedAt, consumed.getConsumedAt());

        RefreshToken active = refreshTokenRepository
                .findActiveBySessionId(session.getId())
                .orElseThrow();

        assertEquals(replacement.getId(), active.getId());
        assertEquals(RefreshTokenStatus.ACTIVE, active.getStatus());
    }


    @Test
    void excludesRevokedTokenFromActiveLookup() {

        UUID identityId = createCustomer();

        AuthSession session = createSession(
                identityId,
                IdentityType.CUSTOMER,
                1
        );

        RefreshToken token = createRefreshToken(session);

        flushAndClear();

        RefreshToken locked = refreshTokenRepository
                .findByIdForUpdate(token.getId())
                .orElseThrow();

        locked.revoke(NOW.plusSeconds(60));

        flushAndClear();

        assertTrue(
                refreshTokenRepository
                        .findActiveBySessionId(session.getId())
                        .isEmpty()
        );

        assertEquals(
                RefreshTokenStatus.REVOKED,
                refreshTokenRepository
                        .findById(token.getId())
                        .orElseThrow()
                        .getStatus()
        );
    }


    // ========================================================
    // SESSION SELECTION CHALLENGE PERSISTENCE
    // ========================================================

    @Test
    void persistsChallengeAndFindsByBinaryHash() {

        UUID identityId = createStaff();

        byte[] hash = randomHash();

        SessionSelectionChallenge challenge =
                challengeRepository.saveAndFlush(
                        SessionSelectionChallenge.create(
                                identityId,
                                hash,
                                1L,
                                "New Staff Device",
                                NOW,
                                NOW.plusSeconds(300)
                        )
                );

        flushAndClear();

        SessionSelectionChallenge persisted =
                challengeRepository
                        .findByTokenHash(hash.clone())
                        .orElseThrow();

        assertEquals(challenge.getId(), persisted.getId());
        assertEquals(identityId, persisted.getIdentityId());
        assertEquals(IdentityType.STAFF, persisted.getIdentityType());
        assertEquals(1L, persisted.getCredentialVersion());
        assertArrayEquals(hash, persisted.getTokenHash());
    }


    @Test
    void acquiresPessimisticChallengeLock() {

        UUID identityId = createStaff();

        SessionSelectionChallenge challenge =
                createChallenge(identityId);

        flushAndClear();

        SessionSelectionChallenge locked =
                challengeRepository
                        .findByIdForUpdate(challenge.getId())
                        .orElseThrow();

        assertEquals(
                LockModeType.PESSIMISTIC_WRITE,
                entityManager.getLockMode(locked)
        );
    }


    @Test
    void findsActiveChallengeForUpdate() {

        UUID identityId = createStaff();

        SessionSelectionChallenge challenge =
                createChallenge(identityId);

        flushAndClear();

        SessionSelectionChallenge locked =
                challengeRepository
                        .findActiveByIdentityIdForUpdate(identityId)
                        .orElseThrow();

        assertEquals(challenge.getId(), locked.getId());

        assertEquals(
                LockModeType.PESSIMISTIC_WRITE,
                entityManager.getLockMode(locked)
        );
    }


    @Test
    void persistsChallengeConsumption() {

        UUID identityId = createStaff();

        SessionSelectionChallenge challenge =
                createChallenge(identityId);

        flushAndClear();

        SessionSelectionChallenge locked =
                challengeRepository
                        .findByIdForUpdate(challenge.getId())
                        .orElseThrow();

        locked.consume(NOW.plusSeconds(30), 1L);

        flushAndClear();

        assertTrue(
                challengeRepository
                        .findActiveByIdentityIdForUpdate(identityId)
                        .isEmpty()
        );

        assertEquals(
                SessionSelectionChallengeStatus.CONSUMED,
                challengeRepository
                        .findById(challenge.getId())
                        .orElseThrow()
                        .getStatus()
        );
    }


    // ========================================================
    // CREDENTIAL VERSION PERSISTENCE
    // ========================================================

    @Test
    void persistsCredentialVersionAcrossPasswordChanges() {

        UUID identityId = createStaff();

        flushAndClear();

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(identityId)
                        .orElseThrow();

        assertEquals(1L, credential.getCredentialVersion());

        credential.changePassword(
                "test-encoded-permanent-password",
                NOW.plusSeconds(60)
        );

        flushAndClear();

        PasswordCredential changed =
                credentialRepository
                        .findByIdentityForUpdate(identityId)
                        .orElseThrow();

        assertEquals(2L, changed.getCredentialVersion());
        assertFalse(changed.isMustChangePassword());

        changed.resetTemporaryPassword(
                "test-encoded-reset-password",
                NOW.plusSeconds(120)
        );

        flushAndClear();

        PasswordCredential reset =
                credentialRepository
                        .findById(identityId)
                        .orElseThrow();

        assertEquals(3L, reset.getCredentialVersion());
        assertTrue(reset.isMustChangePassword());
    }


    @Test
    void invalidatesChallengeAfterCredentialVersionChanges() {

        UUID identityId = createStaff();

        SessionSelectionChallenge challenge =
                createChallenge(identityId);

        flushAndClear();

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(identityId)
                        .orElseThrow();

        credential.resetTemporaryPassword(
                "test-encoded-reset-password",
                NOW.plusSeconds(30)
        );

        flushAndClear();

        PasswordCredential current =
                credentialRepository
                        .findById(identityId)
                        .orElseThrow();

        SessionSelectionChallenge persisted =
                challengeRepository
                        .findById(challenge.getId())
                        .orElseThrow();

        assertEquals(2L, current.getCredentialVersion());
        assertEquals(1L, persisted.getCredentialVersion());

        assertFalse(
                persisted.isUsableAt(
                        NOW.plusSeconds(30),
                        current.getCredentialVersion()
                )
        );
    }


    // ========================================================
    // HELPERS
    // ========================================================

    private UUID createCustomer() {

        String mobileNumber = "+199" + "%012d".formatted(
                ThreadLocalRandom.current()
                        .nextLong(1_000_000_000_000L)
        );

        return identityRepository.saveAndFlush(
                AuthIdentity.createVerifiedCustomer(
                        mobileNumber,
                        NOW
                )
        ).getId();
    }


    private UUID createStaff() {

        String email =
                "session-" + UUID.randomUUID() + "@example.test";

        AuthIdentity identity =
                AuthIdentity.createStaff(null, email, NOW);

        identity.activateAfterPasswordChange(NOW);

        identity = identityRepository.saveAndFlush(identity);

        credentialRepository.saveAndFlush(
                PasswordCredential.createTemporaryCredential(
                        identity.getId(),
                        "test-encoded-temporary-password",
                        NOW
                )
        );

        return identity.getId();
    }


    private AuthSession createSession(
            UUID identityId,
            IdentityType identityType,
            int slot
    ) {

        Instant idleExpiry =
                identityType == IdentityType.CUSTOMER
                        ? NOW.plus(90, ChronoUnit.DAYS)
                        : NOW.plus(12, ChronoUnit.HOURS);

        Instant absoluteExpiry =
                identityType == IdentityType.CUSTOMER
                        ? NOW.plus(180, ChronoUnit.DAYS)
                        : NOW.plus(7, ChronoUnit.DAYS);

        return sessionRepository.saveAndFlush(
                AuthSession.create(
                        identityId,
                        identityType,
                        slot,
                        "Test Device",
                        NOW,
                        idleExpiry,
                        absoluteExpiry
                )
        );
    }


    private RefreshToken createRefreshToken(AuthSession session) {

        return refreshTokenRepository.saveAndFlush(
                RefreshToken.create(
                        session.getId(),
                        randomHash(),
                        NOW,
                        session.getIdleExpiresAt()
                )
        );
    }


    private SessionSelectionChallenge createChallenge(
            UUID identityId
    ) {

        return challengeRepository.saveAndFlush(
                SessionSelectionChallenge.create(
                        identityId,
                        randomHash(),
                        1L,
                        "New Staff Device",
                        NOW,
                        NOW.plusSeconds(300)
                )
        );
    }


    private byte[] randomHash() {

        byte[] hash = new byte[32];

        RANDOM.nextBytes(hash);

        return hash;
    }


    private void flushAndClear() {

        entityManager.flush();

        entityManager.clear();
    }
}