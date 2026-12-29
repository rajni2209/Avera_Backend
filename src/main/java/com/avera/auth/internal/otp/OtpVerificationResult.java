package com.avera.auth.internal.otp;

public enum OtpVerificationResult {

    VERIFIED,

    INVALID_OTP,

    CHALLENGE_NOT_FOUND,

    EXPIRED,

    ATTEMPTS_EXCEEDED,

    SUPERSEDED,

    RATE_LIMITED
}