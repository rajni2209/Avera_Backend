package com.avera.auth.api;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record SessionTokens(
        UUID sessionId,
        String accessToken,
        String refreshToken,
        String tokenType,
        long expiresIn,
        Instant idleExpiresAt,
        Instant absoluteExpiresAt
) {

    public SessionTokens {
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(accessToken);
        Objects.requireNonNull(refreshToken);
        Objects.requireNonNull(tokenType);
        Objects.requireNonNull(idleExpiresAt);
        Objects.requireNonNull(absoluteExpiresAt);

        if (!"Bearer".equals(tokenType)
                || expiresIn <= 0
                || idleExpiresAt.isAfter(absoluteExpiresAt)) {

            throw new IllegalArgumentException(
                    "Invalid session token response."
            );
        }
    }

    @Override
    public String toString() {
        return "SessionTokens[sessionId=" + sessionId
                + ", tokens=REDACTED]";
    }
}