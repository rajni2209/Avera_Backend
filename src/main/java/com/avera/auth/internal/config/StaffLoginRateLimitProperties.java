package com.avera.auth.internal.config;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Max;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "avera.auth.staff-login")
public record StaffLoginRateLimitProperties(

        @Min(1)
        @Max(100)
        int maxAttemptsPerAccount,

        @Min(60)
        @Max(86400)
        int accountWindowSeconds,

        @Min(1)
        @Max(10000)
        int maxAttemptsPerIp,

        @Min(60)
        @Max(86400)
        int ipWindowSeconds

) {
}