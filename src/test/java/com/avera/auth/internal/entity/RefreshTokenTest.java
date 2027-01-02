package com.avera.auth.internal.entity;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class RefreshTokenTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final UUID SESSION_ID =
            UUID.randomUUID();


    @Test
    void createsActiveRefreshToken() {

        RefreshToken token = createToken();

        assertNotNull(token.getId());
        assertEquals(SESSION_ID, token.getSessionId());
        assertEquals(RefreshTokenStatus.ACTIVE, token.getStatus());
        assertEquals(NOW, token.getIssuedAt());
        assertEquals(32, token.getTokenHash().length);
        assertNull(token.getConsumedAt());
        assertNull(token.getReplacedByTokenId());
        assertNull(token.getRevokedAt());
        assertTrue(token.isUsableAt(NOW));
    }


    @Test
    void rejectsInvalidHashLengths() {

        for (int length : new int[]{0, 16, 31, 33, 64}) {

            assertThrows(
                    IllegalArgumentException.class,
                    () -> RefreshToken.create(
                            SESSION_ID,
                            new byte[length],
                            NOW,
                            NOW.plusSeconds(3600)
                    )
            );
        }
    }


    @Test
    void defensivelyCopiesInputHash() {

        byte[] hash = new byte[32];

        hash[0] = 10;

        RefreshToken token = RefreshToken.create(
                SESSION_ID,
                hash,
                NOW,
                NOW.plusSeconds(3600)
        );

        hash[0] = 20;

        assertEquals(10, token.getTokenHash()[0]);
    }


    @Test
    void defensivelyCopiesReturnedHash() {

        RefreshToken token = createToken();

        byte[] hash = token.getTokenHash();

        hash[0] = 99;

        assertEquals(0, token.getTokenHash()[0]);
    }


    @Test
    void rejectsInvalidExpiry() {

        assertThrows(
                IllegalArgumentException.class,
                () -> RefreshToken.create(
                        SESSION_ID,
                        new byte[32],
                        NOW,
                        NOW
                )
        );
    }


    @Test
    void enforcesExpiryBoundary() {

        RefreshToken token = createToken();

        Instant expiry = token.getExpiresAt();

        assertTrue(token.isUsableAt(expiry.minusNanos(1)));
        assertFalse(token.isUsableAt(expiry));
        assertFalse(token.isUsableAt(expiry.plusSeconds(1)));
        assertFalse(token.isUsableAt(NOW.minusSeconds(1)));
    }


    @Test
    void consumesTokenAndLinksReplacement() {

        RefreshToken original = createToken();

        Instant rotatedAt = NOW.plusSeconds(60);

        RefreshToken replacement =
                createReplacement(SESSION_ID, rotatedAt);

        original.consume(replacement, rotatedAt);

        assertEquals(
                RefreshTokenStatus.CONSUMED,
                original.getStatus()
        );

        assertEquals(rotatedAt, original.getConsumedAt());

        assertEquals(
                replacement.getId(),
                original.getReplacedByTokenId()
        );

        assertFalse(original.isUsableAt(rotatedAt));
        assertTrue(replacement.isUsableAt(rotatedAt));
    }


    @Test
    void rejectsCrossSessionReplacement() {

        RefreshToken original = createToken();

        RefreshToken replacement =
                createReplacement(UUID.randomUUID(), NOW);

        assertThrows(
                IllegalArgumentException.class,
                () -> original.consume(replacement, NOW)
        );

        assertTrue(original.isActive());
    }


    @Test
    void rejectsSelfReplacement() {

        RefreshToken token = createToken();

        assertThrows(
                IllegalArgumentException.class,
                () -> token.consume(token, NOW)
        );
    }


    @Test
    void rejectsSecondConsumption() {

        RefreshToken original = createToken();

        original.consume(
                createReplacement(SESSION_ID, NOW),
                NOW
        );

        assertThrows(
                IllegalStateException.class,
                () -> original.consume(
                        createReplacement(SESSION_ID, NOW),
                        NOW
                )
        );
    }


    @Test
    void rejectsConsumptionAfterExpiry() {

        RefreshToken original = createToken();

        Instant expiry = original.getExpiresAt();

        assertThrows(
                IllegalStateException.class,
                () -> original.consume(
                        createReplacement(SESSION_ID, expiry),
                        expiry
                )
        );
    }


    @Test
    void revokesActiveToken() {

        RefreshToken token = createToken();

        Instant revokedAt = NOW.plusSeconds(30);

        token.revoke(revokedAt);

        assertEquals(RefreshTokenStatus.REVOKED, token.getStatus());
        assertEquals(revokedAt, token.getRevokedAt());
        assertFalse(token.isUsableAt(revokedAt));
    }


    @Test
    void preservesConsumedTokenHistory() {

        RefreshToken token = createToken();

        token.consume(
                createReplacement(SESSION_ID, NOW),
                NOW
        );

        assertThrows(
                IllegalStateException.class,
                () -> token.revoke(NOW)
        );

        assertTrue(token.isConsumed());
    }


    @Test
    void expiresTokenAtDeadline() {

        RefreshToken token = createToken();

        token.expire(token.getExpiresAt());

        assertEquals(RefreshTokenStatus.EXPIRED, token.getStatus());
        assertFalse(token.isActive());
    }


    @Test
    void rejectsPrematureExpiration() {

        RefreshToken token = createToken();

        assertThrows(
                IllegalStateException.class,
                () -> token.expire(NOW)
        );
    }


    private RefreshToken createToken() {

        return RefreshToken.create(
                SESSION_ID,
                new byte[32],
                NOW,
                NOW.plusSeconds(3600)
        );
    }


    private RefreshToken createReplacement(
            UUID sessionId,
            Instant issuedAt
    ) {

        byte[] hash = new byte[32];

        hash[0] = 1;

        return RefreshToken.create(
                sessionId,
                hash,
                issuedAt,
                issuedAt.plusSeconds(3600)
        );
    }
}