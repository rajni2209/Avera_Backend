package com.avera.auth.internal.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "avera.auth.password")
public record StaffPasswordProperties(

        @Min(15)
        @Max(128)
        int minLength,

        @Min(64)
        @Max(128)
        int maxLength

) {

    @AssertTrue(message = "Invalid password length policy")
    public boolean isLengthPolicyValid() {

        return minLength <= maxLength;
    }
}