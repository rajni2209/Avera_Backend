package com.avera.auth.internal.dto;

import com.avera.auth.api.SessionTokens;
import com.avera.auth.internal.session.ActiveSessionView;
import com.avera.auth.internal.session.SessionCreationResult;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.UUID;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record StaffLoginResponse(
        String status,
        boolean mustChangePassword,
        boolean sessionIssued,
        UUID sessionId,
        String accessToken,
        String refreshToken,
        String tokenType,
        Long expiresIn,
        String sessionManagementToken,
        Integer maximumSessions,
        Integer activeSessionCount,
        List<ActiveSessionView> activeSessions
) {

    public static StaffLoginResponse passwordChangeRequired() {

        return new StaffLoginResponse(
                "PASSWORD_CHANGE_REQUIRED",
                true,
                false,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null
        );
    }

    public static StaffLoginResponse authenticated(
            SessionTokens tokens
    ) {

        return new StaffLoginResponse(
                "PASSWORD_VERIFIED",
                false,
                true,
                tokens.sessionId(),
                tokens.accessToken(),
                tokens.refreshToken(),
                tokens.tokenType(),
                tokens.expiresIn(),
                null,
                null,
                null,
                null
        );
    }

    public static StaffLoginResponse selectionRequired(
            SessionCreationResult result
    ) {

        if (!result.isSessionLimitReached()) {
            throw new IllegalArgumentException(
                    "Session selection is not required."
            );
        }

        var challenge = result.selectionChallenge();

        return new StaffLoginResponse(
                "SESSION_LIMIT_REACHED",
                false,
                false,
                null,
                null,
                null,
                null,
                challenge.expiresInSeconds(),
                challenge.sessionManagementToken(),
                2,
                result.activeSessions().size(),
                List.copyOf(result.activeSessions())
        );
    }

    @Override
    public String toString() {

        return "StaffLoginResponse[status=" + status
                + ", sessionIssued=" + sessionIssued
                + ", tokens=REDACTED]";
    }
}