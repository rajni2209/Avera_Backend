package com.avera.customer.internal.dto;

import com.avera.auth.api.SessionTokens;

import java.time.Instant;
import java.util.UUID;

public record CustomerOtpVerificationResponse(
        String status,
        boolean newCustomer,
        boolean profileCompleted,
        boolean sessionIssued,
        UUID sessionId,
        String accessToken,
        String refreshToken,
        String tokenType,
        long expiresIn,
        Instant idleExpiresAt,
        Instant absoluteExpiresAt
) {

    public static CustomerOtpVerificationResponse from(
            CustomerLoginResult result,
            SessionTokens tokens
    ) {
        return new CustomerOtpVerificationResponse(
                "OTP_VERIFIED",
                result.newCustomer(),
                result.profileCompleted(),
                true,
                tokens.sessionId(),
                tokens.accessToken(),
                tokens.refreshToken(),
                tokens.tokenType(),
                tokens.expiresIn(),
                tokens.idleExpiresAt(),
                tokens.absoluteExpiresAt()
        );
    }

    @Override
    public String toString() {
        return "CustomerOtpVerificationResponse["
                + "sessionId=" + sessionId
                + ", tokens=REDACTED]";
    }
}