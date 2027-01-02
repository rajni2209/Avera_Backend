package com.avera.auth.internal.session;

import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Validated
@ConfigurationProperties(prefix = "avera.auth.session")
public record SessionProperties(

        @NotNull
        @Valid
        SessionPolicy customer,

        @NotNull
        @Valid
        SessionPolicy staff,

        @NotNull
        Duration selectionChallengeValidity

) {

    public record SessionPolicy(

            @Min(1)
            @Max(2)
            int maxActiveSessions,

            @NotNull
            Duration idleTimeout,

            @NotNull
            Duration absoluteTimeout

    ) {

        @AssertTrue(message = "Invalid session timeout configuration.")
        public boolean isTimeoutConfigurationValid() {

            if (idleTimeout == null || absoluteTimeout == null) {

                return false;
            }

            return !idleTimeout.isZero()
                    && !idleTimeout.isNegative()
                    && !absoluteTimeout.isZero()
                    && !absoluteTimeout.isNegative()
                    && idleTimeout.compareTo(absoluteTimeout) <= 0;
        }
    }


    @AssertTrue(message = "Customer session limit must be one.")
    public boolean isCustomerSessionLimitValid() {

        return customer != null
                && customer.maxActiveSessions() == 1;
    }


    @AssertTrue(message = "Staff session limit must be two.")
    public boolean isStaffSessionLimitValid() {

        return staff != null
                && staff.maxActiveSessions() == 2;
    }


    @AssertTrue(message = "Invalid session selection challenge validity.")
    public boolean isSelectionChallengeValidityValid() {

        return selectionChallengeValidity != null
                && !selectionChallengeValidity.isZero()
                && !selectionChallengeValidity.isNegative()
                && selectionChallengeValidity.compareTo(
                Duration.ofMinutes(5)
        ) <= 0;
    }
}