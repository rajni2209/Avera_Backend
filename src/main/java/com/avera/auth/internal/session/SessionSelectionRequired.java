package com.avera.auth.internal.session;

import java.time.Instant;
import java.util.Objects;

public record SessionSelectionRequired(

        String sessionManagementToken,

        Instant issuedAt,

        Instant expiresAt

) {

    public SessionSelectionRequired {

        Objects.requireNonNull(sessionManagementToken);
        Objects.requireNonNull(issuedAt);
        Objects.requireNonNull(expiresAt);

        if (!sessionManagementToken.startsWith("avst_")
                || sessionManagementToken.length() != 48) {

            throw new IllegalArgumentException(
                    "Invalid session management token."
            );
        }

        if (!expiresAt.isAfter(issuedAt)) {

            throw new IllegalArgumentException(
                    "Invalid challenge expiration."
            );
        }
    }


    public long expiresInSeconds() {

        return expiresAt.getEpochSecond()
                - issuedAt.getEpochSecond();
    }


    @Override
    public String toString() {

        return "SessionSelectionRequired["

                + "sessionManagementToken=[REDACTED]"

                + ", issuedAt=" + issuedAt

                + ", expiresAt=" + expiresAt

                + "]";
    }
}