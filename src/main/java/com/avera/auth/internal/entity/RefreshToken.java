package com.avera.auth.internal.entity;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "auth_refresh_tokens")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class RefreshToken {

    @Id
    private UUID id;

    @Column(name = "session_id", nullable = false, updatable = false)
    private UUID sessionId;

    @Getter(AccessLevel.NONE)
    @Column(name = "token_hash", nullable = false,
            columnDefinition = "BYTEA", updatable = false)
    private byte[] tokenHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private RefreshTokenStatus status;

    @Column(name = "issued_at", nullable = false, updatable = false)
    private Instant issuedAt;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "consumed_at")
    private Instant consumedAt;

    @Column(name = "replaced_by_token_id")
    private UUID replacedByTokenId;

    @Column(name = "revoked_at")
    private Instant revokedAt;


    public static RefreshToken create(
            UUID sessionId,
            byte[] tokenHash,
            Instant now,
            Instant expiresAt
    ) {

        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(tokenHash);
        Objects.requireNonNull(now);
        Objects.requireNonNull(expiresAt);

        if (tokenHash.length != 32) {
            throw new IllegalArgumentException(
                    "Invalid refresh token hash length."
            );
        }

        if (!expiresAt.isAfter(now)) {
            throw new IllegalArgumentException(
                    "Invalid refresh token expiry."
            );
        }

        RefreshToken token = new RefreshToken();

        token.id = UUID.randomUUID();
        token.sessionId = sessionId;
        token.tokenHash = tokenHash.clone();
        token.status = RefreshTokenStatus.ACTIVE;
        token.issuedAt = now;
        token.expiresAt = expiresAt;

        return token;
    }


    public byte[] getTokenHash() {
        return tokenHash.clone();
    }


    public boolean isActive() {
        return status == RefreshTokenStatus.ACTIVE;
    }


    public boolean isConsumed() {
        return status == RefreshTokenStatus.CONSUMED;
    }


    public boolean isExpiredAt(Instant now) {

        Objects.requireNonNull(now);

        return !now.isBefore(expiresAt);
    }


    public boolean isUsableAt(Instant now) {

        Objects.requireNonNull(now);

        return isActive()
                && !now.isBefore(issuedAt)
                && !isExpiredAt(now);
    }


    public void consume(
            RefreshToken replacement,
            Instant now
    ) {

        Objects.requireNonNull(replacement);
        Objects.requireNonNull(now);

        if (!isUsableAt(now)) {
            throw new IllegalStateException(
                    "Refresh token cannot be consumed."
            );
        }

        if (id.equals(replacement.id)
                || !sessionId.equals(replacement.sessionId)
                || !replacement.isUsableAt(now)
                || !replacement.issuedAt.equals(now)) {

            throw new IllegalArgumentException(
                    "Invalid replacement refresh token."
            );
        }

        this.status = RefreshTokenStatus.CONSUMED;
        this.consumedAt = now;
        this.replacedByTokenId = replacement.id;
    }


    public void revoke(Instant now) {

        Objects.requireNonNull(now);

        if (!isActive()) {
            throw new IllegalStateException(
                    "Only active refresh tokens can be revoked."
            );
        }

        if (now.isBefore(issuedAt)) {
            throw new IllegalArgumentException(
                    "Invalid refresh token revocation timestamp."
            );
        }

        this.status = RefreshTokenStatus.REVOKED;
        this.revokedAt = now;
    }


    public void expire(Instant now) {

        Objects.requireNonNull(now);

        if (!isActive() || !isExpiredAt(now)) {
            throw new IllegalStateException(
                    "Refresh token cannot be expired."
            );
        }

        this.status = RefreshTokenStatus.EXPIRED;
    }
}