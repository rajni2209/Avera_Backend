package com.avera.auth.internal.dto;

public record StaffLoginRequest(

        String identifier,

        String password

) {

    @Override
    public String toString() {

        return "StaffLoginRequest[credentials=REDACTED]";
    }
}