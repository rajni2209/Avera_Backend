package com.avera.auth.internal.dto;

import com.avera.auth.api.IdentityType;

import java.util.Set;
import java.util.UUID;

public record AuthenticatedIdentityResponse(
        UUID identityId,
        IdentityType identityType,
        UUID sessionId,
        Set<String> permissions
) {

    public AuthenticatedIdentityResponse {
        permissions = Set.copyOf(permissions);
    }
}