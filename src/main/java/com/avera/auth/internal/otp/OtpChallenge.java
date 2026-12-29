package com.avera.auth.internal.otp;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record OtpChallenge(

        UUID challengeId,

        String mobileNumber,

        String mobileKey,

        String otpHash,

        OtpPurpose purpose,

        Instant createdAt,

        Instant expiresAt,

        int failedAttempts

) {

    public OtpChallenge {

        Objects.requireNonNull(challengeId);
        Objects.requireNonNull(mobileNumber);
        Objects.requireNonNull(mobileKey);
        Objects.requireNonNull(otpHash);
        Objects.requireNonNull(purpose);
        Objects.requireNonNull(createdAt);
        Objects.requireNonNull(expiresAt);

        if (!mobileNumber.matches(
                "^[+][1-9][0-9]{1,14}$")) {
            throw new IllegalArgumentException(
                    "Invalid canonical mobile number"
            );
        }

        if (!mobileKey.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException(
                    "Invalid mobile lookup key"
            );
        }

        if (!otpHash.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException(
                    "Invalid OTP hash"
            );
        }

        if (!expiresAt.isAfter(createdAt)) {
            throw new IllegalArgumentException(
                    "Invalid OTP expiration"
            );
        }

        if (failedAttempts < 0) {
            throw new IllegalArgumentException(
                    "Invalid verification attempt count"
            );
        }
    }


    public boolean isExpired(Instant now) {
        return !now.isBefore(expiresAt);
    }


    public boolean hasExceededAttempts(int maxAttempts) {
        return failedAttempts >= maxAttempts;
    }


    @Override
    public String toString() {
        return "OtpChallenge[purpose=" + purpose
                + ", createdAt=" + createdAt
                + ", expiresAt=" + expiresAt
                + ", failedAttempts=" + failedAttempts
                + "]";
    }
}