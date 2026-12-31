package com.avera.auth.internal.dto;

import java.time.Instant;
import java.util.UUID;

public record StaffAuthenticationResult(

        UUID identityId,

        StaffAuthenticationStatus status,

        Instant authenticatedAt

) {

    public boolean requiresPasswordChange() {

        return status ==
                StaffAuthenticationStatus.PASSWORD_CHANGE_REQUIRED;
    }
}