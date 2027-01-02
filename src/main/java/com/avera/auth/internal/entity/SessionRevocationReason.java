package com.avera.auth.internal.entity;

public enum SessionRevocationReason {

    LOGOUT,
    LOGOUT_ALL,
    SESSION_REPLACED,
    PASSWORD_RESET,
    PASSWORD_CHANGED,
    IDENTITY_DISABLED,
    REFRESH_TOKEN_REUSE,
    ADMIN_REVOKED,
    DEVICE_TRANSFER,
    SECURITY_EVENT
}