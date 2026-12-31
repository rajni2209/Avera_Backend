package com.avera.auth.internal.dto;

public record StaffAccountRequest(

        String mobileNumber,

        String email,

        String roleCode

) {

    @Override
    public String toString() {

        return "StaffAccountRequest[roleCode="
                + roleCode
                + ", personalData=REDACTED]";
    }
}