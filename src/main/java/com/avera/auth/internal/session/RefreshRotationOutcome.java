package com.avera.auth.internal.session;

import java.util.Objects;

public record RefreshRotationOutcome(

        Status status,

        RefreshSessionResult result

) {

    enum Status {

        ROTATED,

        REUSE_DETECTED
    }


    public RefreshRotationOutcome {

        Objects.requireNonNull(status);

        if (status == Status.ROTATED && result == null) {

            throw new IllegalArgumentException(
                    "Successful rotation requires a result."
            );
        }

        if (status == Status.REUSE_DETECTED
                && result != null) {

            throw new IllegalArgumentException(
                    "Reuse detection cannot return a refresh token."
            );
        }
    }


    static RefreshRotationOutcome rotated(
            RefreshSessionResult result
    ) {

        return new RefreshRotationOutcome(
                Status.ROTATED,
                Objects.requireNonNull(result)
        );
    }


    static RefreshRotationOutcome reuseDetected() {

        return new RefreshRotationOutcome(
                Status.REUSE_DETECTED,
                null
        );
    }


    public boolean isReuseDetected() {

        return status == Status.REUSE_DETECTED;
    }
}