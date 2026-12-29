package com.avera.auth.api;

import java.util.UUID;

public record IdentityView(
        UUID identityId,

        IdentityType identityType,

        IdentityStatus status
) {

    public boolean isActive() {
        return status == IdentityStatus.ACTIVE;
    }

}
