package com.avera.auth.internal.dto;

import com.fasterxml.jackson.annotation.JsonIgnore;

public record StaffProvisioningResult(

        StaffAccountResult account,

        @JsonIgnore
        String temporaryPassword

) {

    @Override
    public String toString() {

        return "StaffProvisioningResult[account="
                + account
                + ", temporaryPassword=REDACTED]";
    }
}