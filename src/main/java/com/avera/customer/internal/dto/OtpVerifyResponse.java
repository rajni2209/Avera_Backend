package com.avera.customer.internal.dto;

public record OtpVerifyResponse(

        String status,

        boolean newCustomer,

        boolean profileCompleted,

        boolean sessionIssued

) {

    public static OtpVerifyResponse from(
            CustomerLoginResult result
    ) {

        return new OtpVerifyResponse(

                "OTP_VERIFIED",

                result.newCustomer(),

                result.profileCompleted(),

                false
        );
    }
}