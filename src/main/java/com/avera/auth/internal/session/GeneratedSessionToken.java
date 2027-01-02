package com.avera.auth.internal.session;

import java.util.Objects;

public record GeneratedSessionToken(

        SessionTokenPurpose purpose,

        String tokenValue,

        byte[] tokenHash

) {

    public GeneratedSessionToken {

        Objects.requireNonNull(purpose);
        Objects.requireNonNull(tokenValue);
        Objects.requireNonNull(tokenHash);

        if (tokenHash.length != 32) {

            throw new IllegalArgumentException(
                    "Invalid session token hash length."
            );
        }

        if (!tokenValue.startsWith(purpose.getPrefix())
                || tokenValue.length() != 48) {

            throw new IllegalArgumentException(
                    "Invalid session token format."
            );
        }

        tokenHash = tokenHash.clone();
    }


    @Override
    public byte[] tokenHash() {

        return tokenHash.clone();
    }


    @Override
    public String toString() {

        return "GeneratedSessionToken["

                + "purpose=" + purpose

                + ", tokenValue=[REDACTED]"

                + ", tokenHash=[REDACTED]"

                + "]";
    }
}