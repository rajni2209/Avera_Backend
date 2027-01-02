package com.avera.auth.internal.session;

import java.util.Objects;
import java.util.UUID;

public record SessionRevocationResult(

        UUID identityId,

        int revokedSessions,

        int revokedRefreshTokens,

        int revokedSelectionChallenges

) {

    public SessionRevocationResult {

        Objects.requireNonNull(identityId);

        if (revokedSessions < 0
                || revokedRefreshTokens < 0
                || revokedSelectionChallenges < 0) {

            throw new IllegalArgumentException(
                    "Revocation counts cannot be negative."
            );
        }
    }


    public boolean hasChanges() {

        return revokedSessions > 0
                || revokedRefreshTokens > 0
                || revokedSelectionChallenges > 0;
    }


    public static SessionRevocationResult unchanged(
            UUID identityId
    ) {

        return new SessionRevocationResult(
                identityId,
                0,
                0,
                0
        );
    }
}