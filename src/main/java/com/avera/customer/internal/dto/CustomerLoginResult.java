package com.avera.customer.internal.dto;

import java.time.Instant;
import java.util.UUID;

public record CustomerLoginResult(

        UUID identityId,

        UUID customerId,

        boolean newCustomer,

        boolean profileCompleted,

        Instant authenticatedAt

) {
}