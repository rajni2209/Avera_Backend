package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class SessionSelectionChallengeTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();

    private static final long VERSION = 1L;


    @Test
    void createsActiveStaffChallenge() {

        SessionSelectionChallenge challenge = createChallenge();

        assertNotNull(challenge.getId());
        assertEquals(IDENTITY_ID, challenge.getIdentityId());
        assertEquals(IdentityType.STAFF, challenge.getIdentityType());

        assertEquals(
                SessionSelectionChallengeStatus.ACTIVE,
                challenge.getStatus()
        );

        assertEquals(VERSION, challenge.getCredentialVersion());
        assertEquals(NOW.plusSeconds(300), challenge.getExpiresAt());
        assertTrue(challenge.isUsableAt(NOW, VERSION));
    }


    @Test
    void rejectsInvalidCredentialVersion() {

        assertThrows(
                IllegalArgumentException.class,
                () -> SessionSelectionChallenge.create(
                        IDENTITY_ID,
                        new byte[32],
                        0,
                        null,
                        NOW,
                        NOW.plusSeconds(300)
                )
        );
    }


    @Test
    void rejectsInvalidHashLength() {

        assertThrows(
                IllegalArgumentException.class,
                () -> SessionSelectionChallenge.create(
                        IDENTITY_ID,
                        new byte[16],
                        VERSION,
                        null,
                        NOW,
                        NOW.plusSeconds(300)
                )
        );
    }


    @Test
    void defensivelyCopiesTokenHash() {

        byte[] hash = new byte[32];

        hash[0] = 10;

        SessionSelectionChallenge challenge =
                SessionSelectionChallenge.create(
                        IDENTITY_ID,
                        hash,
                        VERSION,
                        null,
                        NOW,
                        NOW.plusSeconds(300)
                );

        hash[0] = 20;

        assertEquals(10, challenge.getTokenHash()[0]);

        byte[] returnedHash = challenge.getTokenHash();

        returnedHash[0] = 30;

        assertEquals(10, challenge.getTokenHash()[0]);
    }


    @Test
    void enforcesFiveMinuteExpiryBoundary() {

        SessionSelectionChallenge challenge = createChallenge();

        Instant expiry = NOW.plusSeconds(300);

        assertTrue(
                challenge.isUsableAt(expiry.minusNanos(1), VERSION)
        );

        assertFalse(challenge.isUsableAt(expiry, VERSION));

        assertFalse(
                challenge.isUsableAt(NOW.minusSeconds(1), VERSION)
        );
    }


    @Test
    void rejectsOutdatedCredentialVersion() {

        SessionSelectionChallenge challenge = createChallenge();

        assertFalse(challenge.isUsableAt(NOW, VERSION + 1));

        assertThrows(
                IllegalStateException.class,
                () -> challenge.consume(NOW, VERSION + 1)
        );
    }


    @Test
    void consumesValidChallenge() {

        SessionSelectionChallenge challenge = createChallenge();

        Instant consumedAt = NOW.plusSeconds(30);

        challenge.consume(consumedAt, VERSION);

        assertEquals(
                SessionSelectionChallengeStatus.CONSUMED,
                challenge.getStatus()
        );

        assertEquals(consumedAt, challenge.getConsumedAt());
        assertFalse(challenge.isUsableAt(consumedAt, VERSION));
    }


    @Test
    void preventsChallengeReuse() {

        SessionSelectionChallenge challenge = createChallenge();

        challenge.consume(NOW, VERSION);

        assertThrows(
                IllegalStateException.class,
                () -> challenge.consume(NOW, VERSION)
        );
    }


    @Test
    void revokesActiveChallenge() {

        SessionSelectionChallenge challenge = createChallenge();

        challenge.revoke(NOW);

        assertEquals(
                SessionSelectionChallengeStatus.REVOKED,
                challenge.getStatus()
        );

        assertEquals(NOW, challenge.getRevokedAt());
        assertFalse(challenge.isUsableAt(NOW, VERSION));
    }


    @Test
    void expiresChallengeAtDeadline() {

        SessionSelectionChallenge challenge = createChallenge();

        challenge.expire(challenge.getExpiresAt());

        assertEquals(
                SessionSelectionChallengeStatus.EXPIRED,
                challenge.getStatus()
        );
    }


    @Test
    void rejectsPrematureExpiration() {

        SessionSelectionChallenge challenge = createChallenge();

        assertThrows(
                IllegalStateException.class,
                () -> challenge.expire(NOW)
        );
    }


    @Test
    void rejectsConsumptionAfterExpiry() {

        SessionSelectionChallenge challenge = createChallenge();

        assertThrows(
                IllegalStateException.class,
                () -> challenge.consume(
                        challenge.getExpiresAt(),
                        VERSION
                )
        );
    }


    private SessionSelectionChallenge createChallenge() {

        return SessionSelectionChallenge.create(
                IDENTITY_ID,
                new byte[32],
                VERSION,
                "New Staff Device",
                NOW,
                NOW.plusSeconds(300)
        );
    }
}