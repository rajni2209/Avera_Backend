package com.avera.auth.internal.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.Base64;

@Validated
@ConfigurationProperties(prefix = "avera.auth.otp")
public record OtpProperties(

        @Min(6)
        @Max(8)
        int length,

        @NotNull
        Duration validity,

        @NotNull
        Duration resendCooldown,

        @Min(1)
        int maxVerificationAttempts,

        @NotNull
        Duration requestWindow,

        @Min(1)
        int maxRequestsPerMobile,

        @Min(1)
        int maxRequestsPerIp,

        @NotNull
        Duration verificationWindow,

        @Min(1)
        int maxFailuresPerMobile,

        @Min(1)
        int maxVerificationRequestsPerIp,

        String hmacKey

) {

    @AssertTrue(message = "OTP duration configuration is invalid")
    public boolean isDurationPolicyValid() {
        return isPositiveWholeSeconds(validity)
                && isPositiveWholeSeconds(resendCooldown)
                && isPositiveWholeSeconds(requestWindow)
                && isPositiveWholeSeconds(verificationWindow)
                && validity.compareTo(
                Duration.ofMinutes(10)) <= 0
                && resendCooldown.compareTo(validity) <= 0;
    }


    @AssertTrue(message = "OTP attempt configuration is invalid")
    public boolean isAttemptPolicyValid() {
        return maxFailuresPerMobile
                >= maxVerificationAttempts;
    }


    @AssertTrue(message = "OTP HMAC key must contain at least 32 bytes")
    public boolean isHmacKeyValid() {
        if (hmacKey == null || hmacKey.isBlank()) {
            return false;
        }
        try {
            return Base64.getDecoder()
                    .decode(hmacKey)
                    .length >= 32;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }


    private static boolean isPositiveWholeSeconds(
            Duration duration
    ) {
        return duration != null
                && duration.getSeconds() > 0
                && duration.getNano() == 0;
    }


    @Override
    public String toString() {
        return "OtpProperties[hmacKey=REDACTED]";
    }
}