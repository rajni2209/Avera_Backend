package com.avera.customer.internal.dto;

public record CustomerOtpVerificationResponse(

        String status,

        boolean newCustomer,

        boolean profileCompleted,

        boolean sessionIssued,

        String accessToken,

        String tokenType,

        long expiresIn

) {

    @Override
    public String toString() {

        return "CustomerOtpVerificationResponse["

                + "status=" + status

                + ", newCustomer=" + newCustomer

                + ", profileCompleted=" + profileCompleted

                + ", sessionIssued=" + sessionIssued

                + ", accessToken=REDACTED"

                + ", tokenType=" + tokenType

                + ", expiresIn=" + expiresIn

                + "]";
    }
}