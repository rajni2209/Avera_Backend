package com.avera.auth.internal.sms;

import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "avera.auth.sms")
public record SmsProperties(

        @NotNull
        SmsMode mode

) {
}