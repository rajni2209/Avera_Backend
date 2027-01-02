package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class RefreshRotationOutcomeTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");


    @Test
    void createsSuccessfulRotationOutcome() {

        RefreshSessionResult result = createResult();

        RefreshRotationOutcome outcome =
                RefreshRotationOutcome.rotated(result);

        assertEquals(
                RefreshRotationOutcome.Status.ROTATED,
                outcome.status()
        );

        assertEquals(result, outcome.result());

        assertFalse(outcome.isReuseDetected());
    }


    @Test
    void createsReuseDetectedOutcome() {

        RefreshRotationOutcome outcome =
                RefreshRotationOutcome.reuseDetected();

        assertEquals(
                RefreshRotationOutcome.Status.REUSE_DETECTED,
                outcome.status()
        );

        assertTrue(outcome.isReuseDetected());

        assertNull(outcome.result());
    }


    @Test
    void rejectsSuccessfulOutcomeWithoutResult() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new RefreshRotationOutcome(
                        RefreshRotationOutcome.Status.ROTATED,
                        null
                )
        );
    }


    @Test
    void rejectsReuseOutcomeContainingRefreshResult() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new RefreshRotationOutcome(
                        RefreshRotationOutcome.Status.REUSE_DETECTED,
                        createResult()
                )
        );
    }


    @Test
    void rejectsNullStatus() {

        assertThrows(
                NullPointerException.class,
                () -> new RefreshRotationOutcome(
                        null,
                        null
                )
        );
    }


    @Test
    void redactsRefreshTokenFromOutcome() {

        RefreshSessionResult result = createResult();

        RefreshRotationOutcome outcome =
                RefreshRotationOutcome.rotated(result);

        assertFalse(
                outcome.toString()
                        .contains(result.refreshToken())
        );
    }


    private RefreshSessionResult createResult() {

        return new RefreshSessionResult(
                UUID.randomUUID(),
                UUID.randomUUID(),
                IdentityType.CUSTOMER,
                "avrt_" + "A".repeat(43),
                NOW,
                NOW.plusSeconds(3600),
                NOW.plusSeconds(7200)
        );
    }
}