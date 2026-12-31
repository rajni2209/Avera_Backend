package com.avera.auth.internal.dto;

public record StaffPasswordChangeRequest(

        String identifier,

        String currentPassword,

        String newPassword

) {

    @Override
    public String toString() {

        return "StaffPasswordChangeRequest[credentials=REDACTED]";
    }
}