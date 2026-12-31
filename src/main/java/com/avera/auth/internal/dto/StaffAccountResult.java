package com.avera.auth.internal.dto;

import com.avera.auth.api.IdentityStatus;

import java.time.Instant;
import java.util.UUID;

public record StaffAccountResult(

        UUID identityId,

        String roleCode,

        IdentityStatus status,

        boolean mustChangePassword,

        Instant createdAt

) {
}