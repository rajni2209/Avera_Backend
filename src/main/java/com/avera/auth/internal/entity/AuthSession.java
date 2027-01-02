package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "auth_sessions")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AuthSession {

    @Id
    private UUID id;

    @Column(name = "identity_id", nullable = false, updatable = false)
    private UUID identityId;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_type", nullable = false,
            length = 16, updatable = false)
    private IdentityType identityType;

    @Column(name = "session_slot", nullable = false, updatable = false)
    private short sessionSlot;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private SessionStatus status;

    @Column(name = "device_name", length = 150, updatable = false)
    private String deviceName;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "last_refreshed_at", nullable = false)
    private Instant lastRefreshedAt;

    @Column(name = "idle_expires_at", nullable = false)
    private Instant idleExpiresAt;

    @Column(name = "absolute_expires_at", nullable = false,
            updatable = false)
    private Instant absoluteExpiresAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "revocation_reason", length = 40)
    private SessionRevocationReason revocationReason;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;


    public static AuthSession create(
            UUID identityId,
            IdentityType identityType,
            int sessionSlot,
            String deviceName,
            Instant now,
            Instant idleExpiresAt,
            Instant absoluteExpiresAt
    ) {

        Objects.requireNonNull(identityId);
        Objects.requireNonNull(identityType);
        Objects.requireNonNull(now);
        Objects.requireNonNull(idleExpiresAt);
        Objects.requireNonNull(absoluteExpiresAt);

        boolean validSlot = switch (identityType) {
            case CUSTOMER -> sessionSlot == 1;
            case STAFF -> sessionSlot == 1 || sessionSlot == 2;
        };

        if (!validSlot) {
            throw new IllegalArgumentException(
                    "Invalid authentication session slot."
            );
        }

        if (!idleExpiresAt.isAfter(now)
                || idleExpiresAt.isAfter(absoluteExpiresAt)) {

            throw new IllegalArgumentException(
                    "Invalid authentication session expiry."
            );
        }

        if (deviceName != null) {

            deviceName = deviceName.strip();

            if (deviceName.isBlank() || deviceName.length() > 150) {
                throw new IllegalArgumentException(
                        "Invalid device name."
                );
            }
        }

        AuthSession session = new AuthSession();

        session.id = UUID.randomUUID();
        session.identityId = identityId;
        session.identityType = identityType;
        session.sessionSlot = (short) sessionSlot;
        session.status = SessionStatus.ACTIVE;
        session.deviceName = deviceName;
        session.createdAt = now;
        session.lastRefreshedAt = now;
        session.idleExpiresAt = idleExpiresAt;
        session.absoluteExpiresAt = absoluteExpiresAt;
        session.updatedAt = now;

        return session;
    }


    public boolean isActive() {
        return status == SessionStatus.ACTIVE;
    }


    public boolean isExpiredAt(Instant now) {

        Objects.requireNonNull(now);

        return !now.isBefore(idleExpiresAt)
                || !now.isBefore(absoluteExpiresAt);
    }


    public boolean isUsableAt(Instant now) {

        Objects.requireNonNull(now);

        return isActive()
                && !now.isBefore(createdAt)
                && !isExpiredAt(now);
    }


    public void refresh(
            Instant now,
            Instant requestedIdleExpiry
    ) {

        Objects.requireNonNull(now);
        Objects.requireNonNull(requestedIdleExpiry);

        if (!isUsableAt(now) || now.isBefore(updatedAt)) {
            throw new IllegalStateException(
                    "Authentication session cannot be refreshed."
            );
        }

        Instant effectiveExpiry =
                requestedIdleExpiry.isAfter(absoluteExpiresAt)
                        ? absoluteExpiresAt
                        : requestedIdleExpiry;

        if (!effectiveExpiry.isAfter(now)
                || effectiveExpiry.isBefore(idleExpiresAt)) {

            throw new IllegalArgumentException(
                    "Invalid refreshed session expiry."
            );
        }

        this.lastRefreshedAt = now;
        this.idleExpiresAt = effectiveExpiry;
        this.updatedAt = now;
    }


    public void revoke(
            SessionRevocationReason reason,
            Instant now
    ) {

        Objects.requireNonNull(reason);
        Objects.requireNonNull(now);

        if (!isActive()) {
            throw new IllegalStateException(
                    "Only active sessions can be revoked."
            );
        }

        if (now.isBefore(updatedAt)) {
            throw new IllegalArgumentException(
                    "Invalid session revocation timestamp."
            );
        }

        this.status = SessionStatus.REVOKED;
        this.revokedAt = now;
        this.revocationReason = reason;
        this.updatedAt = now;
    }


    public void expire(Instant now) {

        Objects.requireNonNull(now);

        if (!isActive()
                || !isExpiredAt(now)
                || now.isBefore(updatedAt)) {

            throw new IllegalStateException(
                    "Authentication session cannot be expired."
            );
        }

        this.status = SessionStatus.EXPIRED;
        this.updatedAt = now;
    }
}