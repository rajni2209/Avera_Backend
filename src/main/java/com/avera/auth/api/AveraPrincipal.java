package com.avera.auth.api;

import java.security.Principal;
import java.util.Objects;
import java.util.UUID;

public record AveraPrincipal(
        UUID identityId,
        IdentityType identityType,
        UUID tokenId,
        UUID sessionId
) implements Principal {

    public AveraPrincipal {
        Objects.requireNonNull(identityId);
        Objects.requireNonNull(identityType);
        Objects.requireNonNull(tokenId);
        Objects.requireNonNull(sessionId);
    }

    @Override
    public String getName() {
        return identityId.toString();
    }

    public boolean isCustomer() {
        return identityType == IdentityType.CUSTOMER;
    }

    public boolean isStaff() {
        return identityType == IdentityType.STAFF;
    }
}