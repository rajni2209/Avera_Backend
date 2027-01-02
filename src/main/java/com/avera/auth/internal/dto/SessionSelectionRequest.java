package com.avera.auth.internal.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.UUID;

public record SessionSelectionRequest(

        @Size(max = 48)
        String sessionManagementToken,

        @NotNull
        UUID selectedSessionId

) {

    @Override
    public String toString() {
        return "SessionSelectionRequest[token=REDACTED]";
    }
}