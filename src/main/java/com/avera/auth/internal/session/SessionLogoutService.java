package com.avera.auth.internal.session;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.SessionRevocationReason;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;

import com.avera.common.api.AveraException;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import java.util.Objects;
import java.util.UUID;

@Service
@Transactional(isolation = Isolation.READ_COMMITTED)
public class SessionLogoutService {

    private final AuthIdentityRepository identityRepository;

    private final AuthSessionRepository sessionRepository;

    private final SessionRevocationService revocationService;

    private final EntityManager entityManager;

    private final Clock clock;


    public SessionLogoutService(
            AuthIdentityRepository identityRepository,
            AuthSessionRepository sessionRepository,
            SessionRevocationService revocationService,
            EntityManager entityManager,
            @Qualifier("otpClock") Clock clock
    ) {

        this.identityRepository = identityRepository;
        this.sessionRepository = sessionRepository;
        this.revocationService = revocationService;
        this.entityManager = entityManager;
        this.clock = clock;
    }


    // ========================================================
    // CURRENT DEVICE LOGOUT
    // ========================================================

    public SessionRevocationResult logout(
            UUID identityId,
            UUID sessionId
    ) {

        Objects.requireNonNull(identityId);
        Objects.requireNonNull(sessionId);

        return revocationService.revokeSession(
                identityId,
                sessionId,
                SessionRevocationReason.LOGOUT
        );
    }


    // ========================================================
    // STAFF LOGOUT FROM ALL DEVICES
    // ========================================================

    public SessionRevocationResult logoutAll(
            UUID identityId,
            UUID currentSessionId
    ) {

        Objects.requireNonNull(identityId);
        Objects.requireNonNull(currentSessionId);

        AuthIdentity identity =
                identityRepository
                        .findByIdForUpdate(identityId)
                        .orElseThrow(this::invalidSession);

        entityManager.refresh(
                identity,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!identity.isActive()) {

            throw invalidSession();
        }

        if (!identity.isStaff()) {

            throw new AveraException(
                    AveraException.Kind.FORBIDDEN,
                    "STAFF_LOGOUT_ALL_REQUIRED",
                    "Logout from all devices is available to staff."
            );
        }

        AuthSession currentSession =
                sessionRepository
                        .findByIdForUpdate(currentSessionId)
                        .orElseThrow(this::invalidSession);

        entityManager.refresh(
                currentSession,
                LockModeType.PESSIMISTIC_WRITE
        );

        Instant now =
                clock.instant()
                        .truncatedTo(ChronoUnit.MICROS);

        if (!currentSession.getIdentityId().equals(identityId)
                || currentSession.getIdentityType()
                != identity.getIdentityType()
                || !currentSession.isUsableAt(now)) {

            throw invalidSession();
        }

        return revocationService.revokeAllSessions(
                identityId,
                SessionRevocationReason.LOGOUT_ALL
        );
    }


    private AveraException invalidSession() {

        return new AveraException(
                AveraException.Kind.UNAUTHORIZED,
                "INVALID_SESSION",
                "Invalid or expired session."
        );
    }
}