package com.avera.auth.internal.otp;

public enum OtpIssueResult {

    CREATED,

    COOLDOWN,

    MOBILE_RATE_LIMITED,

    IP_RATE_LIMITED,

    VERIFICATION_RATE_LIMITED,

    EXPIRED

}
