package com.avera.auth.internal.dto;

import jakarta.validation.constraints.Size;

public record StaffLoginRequest(

        @Size(max = 254)
        String identifier,

        @Size(max = 256)
        String password,

        @Size(max = 150)
        String deviceName

) {

    public StaffLoginRequest(
            String identifier,
            String password
    ) {
        this(identifier, password, null);
    }

    @Override
    public String toString() {
        return "StaffLoginRequest[credentials=REDACTED]";
    }
}