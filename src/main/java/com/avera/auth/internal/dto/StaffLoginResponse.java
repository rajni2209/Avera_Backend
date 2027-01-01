package com.avera.auth.internal.dto;

import com.avera.auth.api.AccessToken;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.Objects;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record StaffLoginResponse(

        StaffAuthenticationStatus status,

        boolean mustChangePassword,

        boolean sessionIssued,

        String accessToken,

        String tokenType,

        Long expiresIn

) {

    public static StaffLoginResponse from(

            StaffAuthenticationResult result,

            AccessToken accessToken
    ) {

        Objects.requireNonNull(result, "result");


        if (result.requiresPasswordChange()) {

            if (accessToken != null) {

                throw new IllegalArgumentException(
                        "Access token is not allowed before mandatory password change."
                );
            }


            return new StaffLoginResponse(

                    result.status(),

                    true,

                    false,

                    null,

                    null,

                    null
            );
        }


        if (result.status()
                != StaffAuthenticationStatus.PASSWORD_VERIFIED) {

            throw new IllegalArgumentException(
                    "Unsupported staff authentication status."
            );
        }


        Objects.requireNonNull(accessToken, "accessToken");


        return new StaffLoginResponse(

                result.status(),

                false,

                false,

                accessToken.tokenValue(),

                "Bearer",

                accessToken.expiresInSeconds()
        );
    }


    @Override
    public String toString() {

        return "StaffLoginResponse["

                + "status=" + status

                + ", mustChangePassword=" + mustChangePassword

                + ", sessionIssued=" + sessionIssued

                + ", accessToken=REDACTED"

                + ", tokenType=" + tokenType

                + ", expiresIn=" + expiresIn

                + "]";
    }
}