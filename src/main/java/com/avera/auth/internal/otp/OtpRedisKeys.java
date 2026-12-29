package com.avera.auth.internal.otp;

import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

public final class OtpRedisKeys {

    private static final String PREFIX =
            "avera:auth:otp:";


    private OtpRedisKeys() {
    }


    private static String prefix(OtpPurpose purpose) {
        return PREFIX
                + Objects.requireNonNull(purpose)
                .name()
                .toLowerCase(Locale.ROOT)
                + ":";
    }


    public static String challenge(
            OtpPurpose purpose,
            UUID challengeId
    ) {
        return prefix(purpose)
                + "challenge:"
                + Objects.requireNonNull(challengeId);
    }


    public static String activeChallenge(
            OtpPurpose purpose,
            String mobileKey
    ) {
        return prefix(purpose)
                + "active:"
                + validateLookupKey(mobileKey);
    }


    public static String cooldown(
            OtpPurpose purpose,
            String mobileKey
    ) {
        return prefix(purpose)
                + "cooldown:"
                + validateLookupKey(mobileKey);
    }


    public static String mobileRequestRate(
            OtpPurpose purpose,
            String mobileKey
    ) {
        return prefix(purpose)
                + "rate:request:mobile:"
                + validateLookupKey(mobileKey);
    }


    public static String ipRequestRate(
            OtpPurpose purpose,
            String ipKey
    ) {
        return prefix(purpose)
                + "rate:request:ip:"
                + validateLookupKey(ipKey);
    }


    public static String mobileFailureRate(
            OtpPurpose purpose,
            String mobileKey
    ) {
        return prefix(purpose)
                + "rate:failure:mobile:"
                + validateLookupKey(mobileKey);
    }


    public static String ipVerificationRate(
            OtpPurpose purpose,
            String ipKey
    ) {
        return prefix(purpose)
                + "rate:verify:ip:"
                + validateLookupKey(ipKey);
    }


    private static String validateLookupKey(
            String lookupKey
    ) {
        if (lookupKey == null
                || !lookupKey.matches("[0-9a-f]{64}")) {

            throw new IllegalArgumentException(
                    "Invalid Redis lookup key"
            );
        }
        return lookupKey;
    }
}