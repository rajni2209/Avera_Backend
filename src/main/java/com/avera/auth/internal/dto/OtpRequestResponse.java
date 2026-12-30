package com.avera.auth.internal.dto;

import com.avera.auth.internal.otp.OtpRequestReceipt;

import java.time.Instant;
import java.util.UUID;

public record OtpRequestResponse(

        UUID challengeId,

        Instant expiresAt,

        long resendCooldownSeconds,

        String deliveryStatus

) {

    public static OtpRequestResponse from(
            OtpRequestReceipt receipt
    ) {

        return new OtpRequestResponse(

                receipt.challengeId(),

                receipt.expiresAt(),

                receipt.resendCooldownSeconds(),

                receipt.deliveryStatus().name()
        );
    }
}