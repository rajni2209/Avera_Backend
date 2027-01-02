package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record CreatedSession(

        UUID sessionId,

        UUID identityId,

        IdentityType identityType,

        String refreshToken,

        Instant createdAt,

        Instant idleExpiresAt,

        Instant absoluteExpiresAt

) {

    public CreatedSession {

        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(identityId);
        Objects.requireNonNull(identityType);
        Objects.requireNonNull(refreshToken);
        Objects.requireNonNull(createdAt);
        Objects.requireNonNull(idleExpiresAt);
        Objects.requireNonNull(absoluteExpiresAt);

        if (!refreshToken.startsWith("avrt_")
                || refreshToken.length() != 48) {

            throw new IllegalArgumentException(
                    "Invalid refresh token."
            );
        }

        if (!idleExpiresAt.isAfter(createdAt)
                || idleExpiresAt.isAfter(absoluteExpiresAt)) {

            throw new IllegalArgumentException(
                    "Invalid session expiration timestamps."
            );
        }
    }


    @Override
    public String toString() {

        return "CreatedSession["

                + "sessionId=" + sessionId

                + ", identityId=" + identityId

                + ", identityType=" + identityType

                + ", refreshToken=[REDACTED]"

                + ", createdAt=" + createdAt

                + ", idleExpiresAt=" + idleExpiresAt

                + ", absoluteExpiresAt=" + absoluteExpiresAt

                + "]";
    }
}