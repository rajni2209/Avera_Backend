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
@Table(name = "auth_session_selection_challenges")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SessionSelectionChallenge {

    @Id
    private UUID id;

    @Column(name = "identity_id", nullable = false, updatable = false)
    private UUID identityId;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_type", nullable = false,
            length = 16, updatable = false)
    private IdentityType identityType;

    @Getter(AccessLevel.NONE)
    @Column(name = "token_hash", nullable = false,
            columnDefinition = "BYTEA", updatable = false)
    private byte[] tokenHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private SessionSelectionChallengeStatus status;

    @Column(name = "credential_version", nullable = false,
            updatable = false)
    private long credentialVersion;

    @Column(name = "device_name", length = 150, updatable = false)
    private String deviceName;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "consumed_at")
    private Instant consumedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;


    public static SessionSelectionChallenge create(
            UUID identityId,
            byte[] tokenHash,
            long credentialVersion,
            String deviceName,
            Instant now,
            Instant expiresAt
    ) {

        Objects.requireNonNull(identityId);
        Objects.requireNonNull(tokenHash);
        Objects.requireNonNull(now);
        Objects.requireNonNull(expiresAt);

        if (tokenHash.length != 32) {
            throw new IllegalArgumentException(
                    "Invalid session selection token hash length."
            );
        }

        if (credentialVersion < 1) {
            throw new IllegalArgumentException(
                    "Invalid credential version."
            );
        }

        if (!expiresAt.isAfter(now)) {
            throw new IllegalArgumentException(
                    "Invalid session selection challenge expiry."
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

        SessionSelectionChallenge challenge =
                new SessionSelectionChallenge();

        challenge.id = UUID.randomUUID();
        challenge.identityId = identityId;
        challenge.identityType = IdentityType.STAFF;
        challenge.tokenHash = tokenHash.clone();
        challenge.status = SessionSelectionChallengeStatus.ACTIVE;
        challenge.credentialVersion = credentialVersion;
        challenge.deviceName = deviceName;
        challenge.createdAt = now;
        challenge.expiresAt = expiresAt;

        return challenge;
    }


    public byte[] getTokenHash() {
        return tokenHash.clone();
    }


    public boolean isActive() {

        return status == SessionSelectionChallengeStatus.ACTIVE;
    }


    public boolean isExpiredAt(Instant now) {

        Objects.requireNonNull(now);

        return !now.isBefore(expiresAt);
    }


    public boolean isUsableAt(
            Instant now,
            long currentCredentialVersion
    ) {

        Objects.requireNonNull(now);

        return isActive()
                && !now.isBefore(createdAt)
                && !isExpiredAt(now)
                && credentialVersion == currentCredentialVersion;
    }


    public void consume(
            Instant now,
            long currentCredentialVersion
    ) {

        if (!isUsableAt(now, currentCredentialVersion)) {
            throw new IllegalStateException(
                    "Session selection challenge cannot be consumed."
            );
        }

        this.status = SessionSelectionChallengeStatus.CONSUMED;
        this.consumedAt = now;
    }


    public void revoke(Instant now) {

        Objects.requireNonNull(now);

        if (!isActive()) {
            throw new IllegalStateException(
                    "Only active challenges can be revoked."
            );
        }

        if (now.isBefore(createdAt)) {
            throw new IllegalArgumentException(
                    "Invalid challenge revocation timestamp."
            );
        }

        this.status = SessionSelectionChallengeStatus.REVOKED;
        this.revokedAt = now;
    }


    public void expire(Instant now) {

        Objects.requireNonNull(now);

        if (!isActive() || !isExpiredAt(now)) {
            throw new IllegalStateException(
                    "Session selection challenge cannot be expired."
            );
        }

        this.status = SessionSelectionChallengeStatus.EXPIRED;
    }
}