package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.SessionRevocationReason;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class SessionCreationResultTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();

    private static final String REFRESH_TOKEN =
            "avrt_" + "A".repeat(43);

    private static final String SELECTION_TOKEN =
            "avst_" + "A".repeat(43);


    // ========================================================
    // SUCCESSFUL SESSION CREATION RESULT
    // ========================================================

    @Test
    void createsSuccessfulSessionResult() {

        CreatedSession session = createSession();

        SessionCreationResult result =
                SessionCreationResult.created(session);

        assertEquals(
                SessionCreationStatus.SESSION_CREATED,
                result.status()
        );

        assertEquals(session, result.session());

        assertTrue(result.isSessionCreated());

        assertFalse(result.isSessionLimitReached());

        assertTrue(result.activeSessions().isEmpty());

        assertNull(result.selectionChallenge());
    }


    // ========================================================
    // SESSION LIMIT RESULT
    // ========================================================

    @Test
    void createsSessionLimitResult() {

        List<ActiveSessionView> sessions =
                createActiveSessions();

        SessionSelectionRequired challenge =
                createSelectionChallenge();

        SessionCreationResult result =
                SessionCreationResult.limitReached(
                        sessions,
                        challenge
                );

        assertEquals(
                SessionCreationStatus.SESSION_LIMIT_REACHED,
                result.status()
        );

        assertNull(result.session());

        assertEquals(2, result.activeSessions().size());

        assertFalse(result.isSessionCreated());

        assertTrue(result.isSessionLimitReached());

        assertEquals(
                challenge,
                result.selectionChallenge()
        );
    }


    // ========================================================
    // RESULT VALIDATION
    // ========================================================

    @Test
    void rejectsSuccessfulResultWithoutSession() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionCreationResult(
                        SessionCreationStatus.SESSION_CREATED,
                        null,
                        List.of(),
                        null
                )
        );
    }


    @Test
    void rejectsSuccessfulResultWithExistingSessions() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionCreationResult(
                        SessionCreationStatus.SESSION_CREATED,
                        createSession(),
                        createActiveSessions(),
                        null
                )
        );
    }


    @Test
    void rejectsLimitResultContainingCreatedSession() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionCreationResult(
                        SessionCreationStatus.SESSION_LIMIT_REACHED,
                        createSession(),
                        createActiveSessions(),
                        createSelectionChallenge()
                )
        );
    }


    @Test
    void rejectsLimitResultWithoutTwoSessions() {

        assertThrows(
                IllegalArgumentException.class,
                () -> SessionCreationResult.limitReached(
                        List.of(),
                        createSelectionChallenge()
                )
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> SessionCreationResult.limitReached(
                        List.of(createSessionView(1)),
                        createSelectionChallenge()
                )
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> SessionCreationResult.limitReached(
                        List.of(
                                createSessionView(1),
                                createSessionView(2),
                                createSessionView(1)
                        ),
                        createSelectionChallenge()
                )
        );
    }


    @Test
    void rejectsDuplicateSessionIdentifiers() {

        ActiveSessionView session =
                createSessionView(1);

        assertThrows(
                IllegalArgumentException.class,
                () -> SessionCreationResult.limitReached(
                        List.of(session, session),
                        createSelectionChallenge()
                )
        );
    }


    // ========================================================
    // IMMUTABILITY
    // ========================================================

    @Test
    void defensivelyCopiesActiveSessionList() {

        List<ActiveSessionView> sessions =
                new ArrayList<>(createActiveSessions());

        SessionCreationResult result =
                SessionCreationResult.limitReached(
                        sessions,
                        createSelectionChallenge()
                );

        sessions.clear();

        assertEquals(2, result.activeSessions().size());
    }


    @Test
    void preventsModificationOfReturnedSessionList() {

        SessionCreationResult result =
                SessionCreationResult.limitReached(
                        createActiveSessions(),
                        createSelectionChallenge()
                );

        assertThrows(
                UnsupportedOperationException.class,
                () -> result.activeSessions().clear()
        );
    }


    // ========================================================
    // REFRESH TOKEN SECURITY
    // ========================================================

    @Test
    void redactsRefreshTokenFromCreatedSession() {

        String output = createSession().toString();

        assertFalse(output.contains(REFRESH_TOKEN));

        assertTrue(
                output.contains("refreshToken=[REDACTED]")
        );
    }


    @Test
    void redactsRefreshTokenFromCreationResult() {

        SessionCreationResult result =
                SessionCreationResult.created(createSession());

        assertFalse(
                result.toString().contains(REFRESH_TOKEN)
        );
    }


    @Test
    void rejectsInvalidRefreshTokenFormat() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new CreatedSession(
                        UUID.randomUUID(),
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        "invalid-token",
                        NOW,
                        NOW.plusSeconds(3600),
                        NOW.plusSeconds(7200)
                )
        );
    }


    @Test
    void rejectsInvalidSessionExpiry() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new CreatedSession(
                        UUID.randomUUID(),
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        REFRESH_TOKEN,
                        NOW,
                        NOW.plusSeconds(7200),
                        NOW.plusSeconds(3600)
                )
        );
    }


    // ========================================================
    // ACTIVE SESSION VIEW
    // ========================================================

    @Test
    void mapsUsableSessionToView() {

        AuthSession session = createStaffSession(1);

        ActiveSessionView view =
                ActiveSessionView.from(session, NOW);

        assertEquals(
                session.getId(),
                view.sessionId()
        );

        assertEquals(
                session.getDeviceName(),
                view.deviceName()
        );

        assertEquals(
                session.getCreatedAt(),
                view.createdAt()
        );

        assertEquals(
                session.getLastRefreshedAt(),
                view.lastRefreshedAt()
        );

        assertEquals(
                session.getIdleExpiresAt(),
                view.idleExpiresAt()
        );

        assertEquals(
                session.getAbsoluteExpiresAt(),
                view.absoluteExpiresAt()
        );
    }


    @Test
    void rejectsRevokedSessionView() {

        AuthSession session = createStaffSession(1);

        session.revoke(
                SessionRevocationReason.LOGOUT,
                NOW
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> ActiveSessionView.from(session, NOW)
        );
    }


    @Test
    void rejectsExpiredSessionView() {

        AuthSession session = createStaffSession(1);

        assertThrows(
                IllegalArgumentException.class,
                () -> ActiveSessionView.from(
                        session,
                        session.getIdleExpiresAt()
                )
        );
    }


    // ========================================================
    // SESSION SELECTION CHALLENGE VALIDATION
    // ========================================================

    @Test
    void rejectsLimitResultWithoutChallenge() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionCreationResult(
                        SessionCreationStatus.SESSION_LIMIT_REACHED,
                        null,
                        createActiveSessions(),
                        null
                )
        );
    }


    @Test
    void rejectsSuccessfulResultWithChallenge() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionCreationResult(
                        SessionCreationStatus.SESSION_CREATED,
                        createSession(),
                        List.of(),
                        createSelectionChallenge()
                )
        );
    }


    @Test
    void exposesSelectionChallengeValidity() {

        SessionSelectionRequired challenge =
                createSelectionChallenge();

        assertEquals(
                300L,
                challenge.expiresInSeconds()
        );

        assertEquals(
                NOW,
                challenge.issuedAt()
        );

        assertEquals(
                NOW.plusSeconds(300),
                challenge.expiresAt()
        );
    }


    @Test
    void redactsSessionManagementToken() {

        SessionSelectionRequired challenge =
                createSelectionChallenge();

        SessionCreationResult result =
                SessionCreationResult.limitReached(
                        createActiveSessions(),
                        challenge
                );

        assertFalse(
                challenge.toString()
                        .contains(challenge.sessionManagementToken())
        );

        assertFalse(
                result.toString()
                        .contains(challenge.sessionManagementToken())
        );

        assertTrue(
                challenge.toString()
                        .contains(
                                "sessionManagementToken=[REDACTED]"
                        )
        );
    }


    @Test
    void rejectsRefreshTokenAsSelectionChallenge() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new SessionSelectionRequired(
                        REFRESH_TOKEN,
                        NOW,
                        NOW.plusSeconds(300)
                )
        );
    }


    // ========================================================
    // TEST HELPERS
    // ========================================================

    private CreatedSession createSession() {

        return new CreatedSession(
                UUID.randomUUID(),
                IDENTITY_ID,
                IdentityType.CUSTOMER,
                REFRESH_TOKEN,
                NOW,
                NOW.plusSeconds(3600),
                NOW.plusSeconds(7200)
        );
    }


    private List<ActiveSessionView> createActiveSessions() {

        return List.of(
                createSessionView(1),
                createSessionView(2)
        );
    }


    private ActiveSessionView createSessionView(int slot) {

        return ActiveSessionView.from(
                createStaffSession(slot),
                NOW
        );
    }


    private SessionSelectionRequired createSelectionChallenge() {

        return new SessionSelectionRequired(
                SELECTION_TOKEN,
                NOW,
                NOW.plusSeconds(300)
        );
    }


    private AuthSession createStaffSession(int slot) {

        return AuthSession.create(
                IDENTITY_ID,
                IdentityType.STAFF,
                slot,
                "Test Device " + slot,
                NOW,
                NOW.plusSeconds(43200),
                NOW.plusSeconds(604800)
        );
    }
}