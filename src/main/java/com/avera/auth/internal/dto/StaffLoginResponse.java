package com.avera.auth.internal.dto;

public record StaffLoginResponse(

        StaffAuthenticationStatus status,

        boolean mustChangePassword,

        boolean sessionIssued

) {

    public static StaffLoginResponse from(
            StaffAuthenticationResult result
    ) {

        return new StaffLoginResponse(

                result.status(),

                result.requiresPasswordChange(),

                false
        );
    }
}