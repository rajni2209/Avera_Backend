package com.avera.auth.api;

import java.time.Instant;
import java.util.UUID;

public record CustomerAuthenticationResult(

        UUID identityId,

        boolean newCustomer,

        Instant authenticatedAt

) {
}