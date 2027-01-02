package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record RefreshSessionResult(

        UUID sessionId,

        UUID identityId,

        IdentityType identityType,

        String refreshToken,

        Instant refreshedAt,

        Instant idleExpiresAt,

        Instant absoluteExpiresAt

) {

    public RefreshSessionResult {

        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(identityId);
        Objects.requireNonNull(identityType);
        Objects.requireNonNull(refreshToken);
        Objects.requireNonNull(refreshedAt);
        Objects.requireNonNull(idleExpiresAt);
        Objects.requireNonNull(absoluteExpiresAt);

        if (!refreshToken.startsWith("avrt_")
                || refreshToken.length() != 48) {

            throw new IllegalArgumentException(
                    "Invalid refresh token."
            );
        }

        if (!idleExpiresAt.isAfter(refreshedAt)
                || idleExpiresAt.isAfter(absoluteExpiresAt)) {

            throw new IllegalArgumentException(
                    "Invalid session expiration timestamps."
            );
        }
    }


    @Override
    public String toString() {

        return "RefreshSessionResult["

                + "sessionId=" + sessionId

                + ", identityId=" + identityId

                + ", identityType=" + identityType

                + ", refreshToken=[REDACTED]"

                + ", refreshedAt=" + refreshedAt

                + ", idleExpiresAt=" + idleExpiresAt

                + ", absoluteExpiresAt=" + absoluteExpiresAt

                + "]";
    }
}