package com.avera.auth.api;

public final class AuthAuthorities {

    public static final String CUSTOMER =
            "IDENTITY_CUSTOMER";

    public static final String STAFF =
            "IDENTITY_STAFF";

    public static final String PERMISSION_PREFIX =
            "PERMISSION_";

    private AuthAuthorities() {
    }

    public static String permission(String permissionCode) {

        if (permissionCode == null
                || permissionCode.isBlank()) {

            throw new IllegalArgumentException(
                    "Permission code is required"
            );
        }

        return PERMISSION_PREFIX + permissionCode;
    }
}