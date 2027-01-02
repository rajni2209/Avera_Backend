package com.avera.auth.internal.session;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class SessionRevocationResultTest {

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();


    @Test
    void createsValidRevocationResult() {

        SessionRevocationResult result =
                new SessionRevocationResult(
                        IDENTITY_ID,
                        2,
                        2,
                        1
                );

        assertEquals(IDENTITY_ID, result.identityId());

        assertEquals(2, result.revokedSessions());

        assertEquals(2, result.revokedRefreshTokens());

        assertEquals(1, result.revokedSelectionChallenges());

        assertTrue(result.hasChanges());
    }


    @Test
    void createsUnchangedResult() {

        SessionRevocationResult result =
                SessionRevocationResult.unchanged(
                        IDENTITY_ID
                );

        assertEquals(IDENTITY_ID, result.identityId());

        assertEquals(0, result.revokedSessions());

        assertEquals(0, result.revokedRefreshTokens());

        assertEquals(0, result.revokedSelectionChallenges());

        assertFalse(result.hasChanges());
    }


    @Test
    void rejectsNullIdentity() {

        assertThrows(
                NullPointerException.class,
                () -> new SessionRevocationResult(
                        null,
                        0,
                        0,
                        0
                )
        );
    }


    @Test
    void rejectsNegativeSessionCount() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionRevocationResult(
                        IDENTITY_ID,
                        -1,
                        0,
                        0
                )
        );
    }


    @Test
    void rejectsNegativeRefreshTokenCount() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionRevocationResult(
                        IDENTITY_ID,
                        0,
                        -1,
                        0
                )
        );
    }


    @Test
    void rejectsNegativeChallengeCount() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionRevocationResult(
                        IDENTITY_ID,
                        0,
                        0,
                        -1
                )
        );
    }


    @Test
    void detectsRefreshTokenOnlyChanges() {

        SessionRevocationResult result =
                new SessionRevocationResult(
                        IDENTITY_ID,
                        0,
                        1,
                        0
                );

        assertTrue(result.hasChanges());
    }


    @Test
    void detectsChallengeOnlyChanges() {

        SessionRevocationResult result =
                new SessionRevocationResult(
                        IDENTITY_ID,
                        0,
                        0,
                        1
                );

        assertTrue(result.hasChanges());
    }
}