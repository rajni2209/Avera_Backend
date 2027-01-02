package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class RefreshSessionResultTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final UUID SESSION_ID =
            UUID.randomUUID();

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();

    private static final String REFRESH_TOKEN =
            "avrt_" + "A".repeat(43);


    @Test
    void createsValidRefreshResult() {

        RefreshSessionResult result = createResult();

        assertEquals(SESSION_ID, result.sessionId());
        assertEquals(IDENTITY_ID, result.identityId());
        assertEquals(IdentityType.CUSTOMER, result.identityType());
        assertEquals(REFRESH_TOKEN, result.refreshToken());
        assertEquals(NOW, result.refreshedAt());
        assertEquals(NOW.plusSeconds(3600), result.idleExpiresAt());
        assertEquals(NOW.plusSeconds(7200), result.absoluteExpiresAt());
    }


    @Test
    void rejectsNullSessionId() {

        assertThrows(
                NullPointerException.class,
                () -> new RefreshSessionResult(
                        null,
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        REFRESH_TOKEN,
                        NOW,
                        NOW.plusSeconds(3600),
                        NOW.plusSeconds(7200)
                )
        );
    }


    @Test
    void rejectsNullRefreshToken() {

        assertThrows(
                NullPointerException.class,
                () -> new RefreshSessionResult(
                        SESSION_ID,
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        null,
                        NOW,
                        NOW.plusSeconds(3600),
                        NOW.plusSeconds(7200)
                )
        );
    }


    @Test
    void rejectsSelectionToken() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new RefreshSessionResult(
                        SESSION_ID,
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        "avst_" + "A".repeat(43),
                        NOW,
                        NOW.plusSeconds(3600),
                        NOW.plusSeconds(7200)
                )
        );
    }


    @Test
    void rejectsInvalidTokenLength() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new RefreshSessionResult(
                        SESSION_ID,
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        "avrt_invalid",
                        NOW,
                        NOW.plusSeconds(3600),
                        NOW.plusSeconds(7200)
                )
        );
    }


    @Test
    void rejectsIdleExpiryAtRefreshTime() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new RefreshSessionResult(
                        SESSION_ID,
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        REFRESH_TOKEN,
                        NOW,
                        NOW,
                        NOW.plusSeconds(7200)
                )
        );
    }


    @Test
    void rejectsIdleExpiryBeyondAbsoluteExpiry() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new RefreshSessionResult(
                        SESSION_ID,
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        REFRESH_TOKEN,
                        NOW,
                        NOW.plusSeconds(7200),
                        NOW.plusSeconds(3600)
                )
        );
    }


    @Test
    void redactsRefreshToken() {

        String output = createResult().toString();

        assertFalse(output.contains(REFRESH_TOKEN));

        assertTrue(
                output.contains("refreshToken=[REDACTED]")
        );
    }


    private RefreshSessionResult createResult() {

        return new RefreshSessionResult(
                SESSION_ID,
                IDENTITY_ID,
                IdentityType.CUSTOMER,
                REFRESH_TOKEN,
                NOW,
                NOW.plusSeconds(3600),
                NOW.plusSeconds(7200)
        );
    }
}