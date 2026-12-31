package com.avera.auth.internal.dto;

import jakarta.validation.constraints.Size;

public record StaffPasswordChangeRequest(

        @Size(max = 254)
        String identifier,

        @Size(max = 256)
        String currentPassword,

        @Size(max = 256)
        String newPassword

) {

    @Override
    public String toString() {

        return "StaffPasswordChangeRequest[credentials=REDACTED]";
    }
}