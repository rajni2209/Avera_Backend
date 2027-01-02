package com.avera.auth.internal.dto;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record StaffAuthenticationResult(
        UUID identityId,
        StaffAuthenticationStatus status,
        Instant authenticatedAt,
        long credentialVersion
) {

    public StaffAuthenticationResult {
        Objects.requireNonNull(identityId);
        Objects.requireNonNull(status);
        Objects.requireNonNull(authenticatedAt);

        if (credentialVersion < 1) {
            throw new IllegalArgumentException(
                    "Invalid credential version."
            );
        }
    }

    public boolean requiresPasswordChange() {
        return status ==
                StaffAuthenticationStatus.PASSWORD_CHANGE_REQUIRED;
    }
}