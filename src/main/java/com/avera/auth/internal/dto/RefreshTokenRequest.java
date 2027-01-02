package com.avera.auth.internal.dto;

import jakarta.validation.constraints.Size;

public record RefreshTokenRequest(

        @Size(max = 48)
        String refreshToken

) {

    @Override
    public String toString() {
        return "RefreshTokenRequest[token=REDACTED]";
    }
}