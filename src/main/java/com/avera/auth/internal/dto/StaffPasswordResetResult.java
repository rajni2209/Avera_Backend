package com.avera.auth.internal.dto;

import com.avera.auth.api.IdentityStatus;
import com.fasterxml.jackson.annotation.JsonIgnore;

import java.time.Instant;
import java.util.UUID;

public record StaffPasswordResetResult(

        UUID identityId,

        IdentityStatus status,

        boolean mustChangePassword,

        Instant resetAt,

        @JsonIgnore
        String temporaryPassword

) {

    @Override
    public String toString() {

        return "StaffPasswordResetResult[identityId="
                + identityId
                + ", status="
                + status
                + ", temporaryPassword=REDACTED]";
    }
}