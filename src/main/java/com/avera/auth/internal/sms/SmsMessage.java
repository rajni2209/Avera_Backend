package com.avera.auth.internal.sms;

import com.avera.auth.internal.otp.OtpPurpose;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record SmsMessage(

        UUID challengeId,

        String mobileNumber,

        String otp,

        OtpPurpose purpose,

        Instant expiresAt

) {

    public SmsMessage {

        Objects.requireNonNull(challengeId);
        Objects.requireNonNull(purpose);
        Objects.requireNonNull(expiresAt);

        if (mobileNumber == null
                || !mobileNumber.matches(
                "^[+][1-9][0-9]{1,14}$")) {

            throw new IllegalArgumentException(
                    "Canonical mobile number is required"
            );
        }

        if (otp == null
                || !otp.matches("[0-9]{6,8}")) {

            throw new IllegalArgumentException(
                    "Invalid OTP format"
            );
        }
    }


    public boolean isExpired(Instant now) {

        return !now.isBefore(expiresAt);
    }


    @Override
    public String toString() {

        return "SmsMessage[purpose=" + purpose
                + ", expiresAt=" + expiresAt
                + ", sensitiveData=REDACTED]";
    }
}