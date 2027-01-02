package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuthSessionTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();


    @Test
    void createsActiveCustomerSession() {

        AuthSession session = customerSession();

        assertNotNull(session.getId());
        assertEquals(IDENTITY_ID, session.getIdentityId());
        assertEquals(IdentityType.CUSTOMER, session.getIdentityType());
        assertEquals(1, session.getSessionSlot());
        assertEquals(SessionStatus.ACTIVE, session.getStatus());
        assertEquals(NOW, session.getCreatedAt());
        assertEquals(NOW, session.getLastRefreshedAt());
        assertEquals(NOW, session.getUpdatedAt());
        assertNull(session.getRevokedAt());
        assertNull(session.getRevocationReason());
        assertTrue(session.isUsableAt(NOW));
    }


    @Test
    void rejectsInvalidCustomerSlots() {

        for (int slot : new int[]{-1, 0, 2, 3}) {

            assertThrows(
                    IllegalArgumentException.class,
                    () -> createSession(IdentityType.CUSTOMER, slot)
            );
        }
    }


    @Test
    void allowsBothStaffSlots() {

        assertEquals(
                1,
                createSession(IdentityType.STAFF, 1).getSessionSlot()
        );

        assertEquals(
                2,
                createSession(IdentityType.STAFF, 2).getSessionSlot()
        );
    }


    @Test
    void rejectsInvalidStaffSlots() {

        for (int slot : new int[]{-1, 0, 3}) {

            assertThrows(
                    IllegalArgumentException.class,
                    () -> createSession(IdentityType.STAFF, slot)
            );
        }
    }


    @Test
    void rejectsInvalidExpiry() {

        assertThrows(
                IllegalArgumentException.class,
                () -> AuthSession.create(
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        1,
                        null,
                        NOW,
                        NOW,
                        NOW.plus(180, ChronoUnit.DAYS)
                )
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> AuthSession.create(
                        IDENTITY_ID,
                        IdentityType.CUSTOMER,
                        1,
                        null,
                        NOW,
                        NOW.plus(181, ChronoUnit.DAYS),
                        NOW.plus(180, ChronoUnit.DAYS)
                )
        );
    }


    @Test
    void rejectsInvalidDeviceNames() {

        for (String name : new String[]{"   ", "x".repeat(151)}) {

            assertThrows(
                    IllegalArgumentException.class,
                    () -> AuthSession.create(
                            IDENTITY_ID,
                            IdentityType.CUSTOMER,
                            1,
                            name,
                            NOW,
                            NOW.plus(90, ChronoUnit.DAYS),
                            NOW.plus(180, ChronoUnit.DAYS)
                    )
            );
        }
    }


    @Test
    void enforcesIdleExpiryBoundary() {

        AuthSession session = customerSession();

        Instant expiry = session.getIdleExpiresAt();

        assertTrue(session.isUsableAt(expiry.minusNanos(1)));
        assertFalse(session.isUsableAt(expiry));
        assertFalse(session.isUsableAt(expiry.plusSeconds(1)));
        assertFalse(session.isUsableAt(NOW.minusSeconds(1)));
    }


    @Test
    void refreshExtendsIdleExpiry() {

        AuthSession session = customerSession();

        Instant refreshedAt = NOW.plus(30, ChronoUnit.DAYS);

        Instant requestedExpiry =
                refreshedAt.plus(90, ChronoUnit.DAYS);

        session.refresh(refreshedAt, requestedExpiry);

        assertEquals(refreshedAt, session.getLastRefreshedAt());
        assertEquals(refreshedAt, session.getUpdatedAt());
        assertEquals(requestedExpiry, session.getIdleExpiresAt());

        assertEquals(
                NOW.plus(180, ChronoUnit.DAYS),
                session.getAbsoluteExpiresAt()
        );
    }


    @Test
    void refreshCannotExtendAbsoluteExpiry() {

        AuthSession session = customerSession();

        Instant firstRefresh = NOW.plus(80, ChronoUnit.DAYS);

        session.refresh(
                firstRefresh,
                firstRefresh.plus(90, ChronoUnit.DAYS)
        );

        Instant secondRefresh = NOW.plus(150, ChronoUnit.DAYS);

        session.refresh(
                secondRefresh,
                secondRefresh.plus(90, ChronoUnit.DAYS)
        );

        assertEquals(
                session.getAbsoluteExpiresAt(),
                session.getIdleExpiresAt()
        );

        assertFalse(
                session.isUsableAt(session.getAbsoluteExpiresAt())
        );
    }


    @Test
    void rejectsRefreshAfterExpiry() {

        AuthSession session = customerSession();

        Instant expiredAt = session.getIdleExpiresAt();

        assertThrows(
                IllegalStateException.class,
                () -> session.refresh(
                        expiredAt,
                        expiredAt.plus(90, ChronoUnit.DAYS)
                )
        );
    }


    @Test
    void rejectsShortenedIdleExpiry() {

        AuthSession session = customerSession();

        assertThrows(
                IllegalArgumentException.class,
                () -> session.refresh(
                        NOW.plusSeconds(60),
                        NOW.plus(30, ChronoUnit.DAYS)
                )
        );
    }


    @Test
    void revokesSessionWithMetadata() {

        AuthSession session = customerSession();

        Instant revokedAt = NOW.plusSeconds(60);

        session.revoke(
                SessionRevocationReason.LOGOUT,
                revokedAt
        );

        assertEquals(SessionStatus.REVOKED, session.getStatus());
        assertEquals(revokedAt, session.getRevokedAt());
        assertEquals(revokedAt, session.getUpdatedAt());

        assertEquals(
                SessionRevocationReason.LOGOUT,
                session.getRevocationReason()
        );

        assertFalse(session.isUsableAt(revokedAt));
    }


    @Test
    void preventsRevokedSessionReactivation() {

        AuthSession session = customerSession();

        session.revoke(SessionRevocationReason.LOGOUT, NOW);

        assertThrows(
                IllegalStateException.class,
                () -> session.refresh(
                        NOW,
                        NOW.plus(90, ChronoUnit.DAYS)
                )
        );

        assertThrows(
                IllegalStateException.class,
                () -> session.revoke(
                        SessionRevocationReason.LOGOUT_ALL,
                        NOW
                )
        );
    }


    @Test
    void expiresSessionAtDeadline() {

        AuthSession session = customerSession();

        Instant expiry = session.getIdleExpiresAt();

        session.expire(expiry);

        assertEquals(SessionStatus.EXPIRED, session.getStatus());
        assertEquals(expiry, session.getUpdatedAt());
        assertNull(session.getRevokedAt());
        assertFalse(session.isUsableAt(expiry));
    }


    @Test
    void rejectsPrematureExpiration() {

        AuthSession session = customerSession();

        assertThrows(
                IllegalStateException.class,
                () -> session.expire(NOW)
        );
    }


    @Test
    void preventsExpiredSessionReactivation() {

        AuthSession session = customerSession();

        Instant expiry = session.getIdleExpiresAt();

        session.expire(expiry);

        assertThrows(
                IllegalStateException.class,
                () -> session.refresh(
                        expiry,
                        expiry.plus(90, ChronoUnit.DAYS)
                )
        );
    }


    private AuthSession customerSession() {

        return createSession(IdentityType.CUSTOMER, 1);
    }


    private AuthSession createSession(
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

        return AuthSession.create(
                IDENTITY_ID,
                identityType,
                slot,
                "Test Device",
                NOW,
                idleExpiry,
                absoluteExpiry
        );
    }
}