package com.avera.auth.internal.otp;

import java.util.Objects;

public record OtpVerification(

        OtpVerificationResult result,

        String mobileNumber

) {

    public OtpVerification {

        Objects.requireNonNull(result);

        if (result == OtpVerificationResult.VERIFIED) {

            if (mobileNumber == null
                    || mobileNumber.isBlank()) {

                throw new IllegalArgumentException(
                        "Verified mobile number is required"
                );
            }

        } else if (mobileNumber != null) {

            throw new IllegalArgumentException(
                    "Failed verification cannot expose mobile number"
            );
        }
    }


    public static OtpVerification verified(
            String mobileNumber
    ) {
        return new OtpVerification(
                OtpVerificationResult.VERIFIED,
                mobileNumber
        );
    }


    public static OtpVerification failure(
            OtpVerificationResult result
    ) {
        return new OtpVerification(result, null);
    }


    public boolean isVerified() {
        return result == OtpVerificationResult.VERIFIED;
    }


    @Override
    public String toString() {
        return "OtpVerification[result=" + result + "]";
    }
}