package com.avera.auth.internal.dto;

import com.avera.auth.api.IdentityStatus;

import java.time.Instant;
import java.util.UUID;

public record StaffPasswordChangeResult(

        UUID identityId,

        IdentityStatus status,

        boolean mustChangePassword,

        Instant passwordChangedAt

) {
}