package com.avera.auth.internal.dto;

import com.avera.auth.api.IdentityStatus;

public record StaffPasswordChangeResponse(

        String status,

        IdentityStatus accountStatus,

        boolean mustChangePassword,

        boolean sessionIssued

) {

    public static StaffPasswordChangeResponse from(
            StaffPasswordChangeResult result
    ) {

        return new StaffPasswordChangeResponse(

                "PASSWORD_CHANGED",

                result.status(),

                result.mustChangePassword(),

                false
        );
    }
}