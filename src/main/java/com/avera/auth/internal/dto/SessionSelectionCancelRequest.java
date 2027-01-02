package com.avera.auth.internal.dto;

import jakarta.validation.constraints.Size;

public record SessionSelectionCancelRequest(

        @Size(max = 48)
        String sessionManagementToken

) {

    @Override
    public String toString() {
        return "SessionSelectionCancelRequest[token=REDACTED]";
    }
}