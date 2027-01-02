package com.avera.auth.internal.session;

import com.avera.auth.internal.entity.AuthSession;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record ActiveSessionView(

        UUID sessionId,

        String deviceName,

        Instant createdAt,

        Instant lastRefreshedAt,

        Instant idleExpiresAt,

        Instant absoluteExpiresAt

) {

    public ActiveSessionView {

        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(createdAt);
        Objects.requireNonNull(lastRefreshedAt);
        Objects.requireNonNull(idleExpiresAt);
        Objects.requireNonNull(absoluteExpiresAt);
    }


    public static ActiveSessionView from(
            AuthSession session,
            Instant now
    ) {

        Objects.requireNonNull(session);
        Objects.requireNonNull(now);

        if (!session.isUsableAt(now)) {

            throw new IllegalArgumentException(
                    "Session is not usable."
            );
        }

        return new ActiveSessionView(

                session.getId(),

                session.getDeviceName(),

                session.getCreatedAt(),

                session.getLastRefreshedAt(),

                session.getIdleExpiresAt(),

                session.getAbsoluteExpiresAt()
        );
    }
}