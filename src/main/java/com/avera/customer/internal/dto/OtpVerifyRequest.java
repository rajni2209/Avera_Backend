package com.avera.customer.internal.dto;

import jakarta.validation.constraints.Size;

import java.util.UUID;

public record OtpVerifyRequest(

        UUID challengeId,

        @Size(max = 64)
        String otp,

        @Size(max = 150)
        String deviceName

) {

    @Override
    public String toString() {
        return "OtpVerifyRequest[sensitiveData=REDACTED]";
    }
}