package com.avera.auth.internal.jwt;

import java.time.Instant;

public record AccessToken(

        String tokenValue,

        Instant issuedAt,

        Instant expiresAt,

        long expiresInSeconds

) {

    @Override
    public String toString() {

        return "AccessToken["

                + "tokenValue=REDACTED"

                + ", issuedAt=" + issuedAt

                + ", expiresAt=" + expiresAt

                + ", expiresInSeconds=" + expiresInSeconds

                + "]";
    }
}