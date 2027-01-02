package com.avera.auth.internal.session;

import java.util.List;
import java.util.Objects;

public record SessionCreationResult(

        SessionCreationStatus status,

        CreatedSession session,

        List<ActiveSessionView> activeSessions,

        SessionSelectionRequired selectionChallenge

) {

    public SessionCreationResult {

        Objects.requireNonNull(status);
        Objects.requireNonNull(activeSessions);

        activeSessions = List.copyOf(activeSessions);

        switch (status) {

            case SESSION_CREATED -> {

                if (session == null
                        || !activeSessions.isEmpty()
                        || selectionChallenge != null) {

                    throw new IllegalArgumentException(
                            "Invalid successful session result."
                    );
                }
            }

            case SESSION_LIMIT_REACHED -> {

                if (session != null
                        || selectionChallenge == null
                        || activeSessions.size() != 2
                        || activeSessions.get(0).sessionId()
                        .equals(
                                activeSessions.get(1).sessionId()
                        )) {

                    throw new IllegalArgumentException(
                            "Invalid session limit result."
                    );
                }
            }
        }
    }


    public static SessionCreationResult created(
            CreatedSession session
    ) {

        return new SessionCreationResult(
                SessionCreationStatus.SESSION_CREATED,
                Objects.requireNonNull(session),
                List.of(),
                null
        );
    }


    public static SessionCreationResult limitReached(
            List<ActiveSessionView> activeSessions,
            SessionSelectionRequired selectionChallenge
    ) {

        return new SessionCreationResult(
                SessionCreationStatus.SESSION_LIMIT_REACHED,
                null,
                activeSessions,
                Objects.requireNonNull(selectionChallenge)
        );
    }


    public boolean isSessionCreated() {

        return status == SessionCreationStatus.SESSION_CREATED;
    }


    public boolean isSessionLimitReached() {

        return status == SessionCreationStatus.SESSION_LIMIT_REACHED;
    }
}