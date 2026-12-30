package com.avera.auth.internal.otp;

import java.time.Instant;
import java.util.UUID;

public record OtpRequestReceipt(

        UUID challengeId,

        Instant expiresAt,

        long resendCooldownSeconds,

        DeliveryStatus deliveryStatus

) {

    public enum DeliveryStatus {

        SUBMITTED,

        SIMULATED,

        UNCERTAIN
    }
}