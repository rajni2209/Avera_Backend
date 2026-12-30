package com.avera.auth.internal.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record OtpRequest(

        @NotBlank
        @Size(max = 64)
        String mobileNumber

) {

    @Override
    public String toString() {
        return "OtpRequest[mobileNumber=REDACTED]";
    }
}