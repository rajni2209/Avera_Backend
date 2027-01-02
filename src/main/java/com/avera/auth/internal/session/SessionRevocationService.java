package com.avera.auth.internal.session;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.RefreshToken;
import com.avera.auth.internal.entity.SessionSelectionChallenge;
import com.avera.auth.internal.entity.SessionStatus;
import com.avera.auth.internal.entity.SessionRevocationReason;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;
import com.avera.auth.internal.repository.RefreshTokenRepository;
import com.avera.auth.internal.repository.SessionSelectionChallengeRepository;

import com.avera.common.api.AveraException;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Service
@Transactional(propagation = Propagation.MANDATORY)
public class SessionRevocationService {

    private final AuthIdentityRepository identityRepository;

    private final AuthSessionRepository sessionRepository;

    private final RefreshTokenRepository refreshTokenRepository;

    private final SessionSelectionChallengeRepository challengeRepository;

    private final EntityManager entityManager;

    private final Clock clock;


    public SessionRevocationService(
            AuthIdentityRepository identityRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            SessionSelectionChallengeRepository challengeRepository,
            EntityManager entityManager,
            @Qualifier("otpClock") Clock clock
    ) {

        this.identityRepository = identityRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.challengeRepository = challengeRepository;
        this.entityManager = entityManager;
        this.clock = clock;
    }


    // ========================================================
    // REVOKE A SINGLE SESSION
    // ========================================================

    public SessionRevocationResult revokeSession(
            UUID identityId,
            UUID sessionId,
            SessionRevocationReason reason
    ) {

        Objects.requireNonNull(identityId);
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(reason);

        lockIdentity(identityId);

        Optional<AuthSession> optionalSession =
                sessionRepository.findByIdForUpdate(sessionId);

        if (optionalSession.isEmpty()) {

            return SessionRevocationResult.unchanged(
                    identityId
            );
        }

        AuthSession session = optionalSession.get();

        entityManager.refresh(
                session,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!session.getIdentityId().equals(identityId)) {

            return SessionRevocationResult.unchanged(
                    identityId
            );
        }

        Instant now = currentTime();

        int revokedSessions =
                revokeSessionEntity(session, reason, now);

        int revokedTokens =
                revokeActiveRefreshToken(
                        session.getId(),
                        now
                );

        entityManager.flush();

        return new SessionRevocationResult(
                identityId,
                revokedSessions,
                revokedTokens,
                0
        );
    }


    // ========================================================
    // REVOKE ALL SESSIONS AND SELECTION CHALLENGES
    // ========================================================

    public SessionRevocationResult revokeAllSessions(
            UUID identityId,
            SessionRevocationReason reason
    ) {

        Objects.requireNonNull(identityId);
        Objects.requireNonNull(reason);

        lockIdentity(identityId);

        List<AuthSession> sessions =
                sessionRepository
                        .findByIdentityAndStatusForUpdate(
                                identityId,
                                SessionStatus.ACTIVE
                        );

        Instant now = currentTime();

        int revokedSessions = 0;

        int revokedTokens = 0;

        for (AuthSession session : sessions) {

            entityManager.refresh(
                    session,
                    LockModeType.PESSIMISTIC_WRITE
            );

            revokedSessions += revokeSessionEntity(
                    session,
                    reason,
                    now
            );

            revokedTokens += revokeActiveRefreshToken(
                    session.getId(),
                    now
            );
        }

        int revokedChallenges =
                revokeSelectionChallenge(
                        identityId,
                        now
                );

        entityManager.flush();

        return new SessionRevocationResult(
                identityId,
                revokedSessions,
                revokedTokens,
                revokedChallenges
        );
    }


    // ========================================================
    // SESSION ENTITY REVOCATION
    // ========================================================

    private int revokeSessionEntity(
            AuthSession session,
            SessionRevocationReason reason,
            Instant now
    ) {

        if (!session.isActive()) {

            return 0;
        }

        session.revoke(reason, now);

        return 1;
    }


    // ========================================================
    // ACTIVE REFRESH TOKEN REVOCATION
    // ========================================================

    private int revokeActiveRefreshToken(
            UUID sessionId,
            Instant now
    ) {

        Optional<RefreshToken> optionalToken =
                refreshTokenRepository
                        .findActiveBySessionIdForUpdate(
                                sessionId
                        );

        if (optionalToken.isEmpty()) {

            return 0;
        }

        RefreshToken token = optionalToken.get();

        entityManager.refresh(
                token,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!token.isActive()) {

            return 0;
        }

        token.revoke(now);

        return 1;
    }


    // ========================================================
    // SESSION SELECTION CHALLENGE REVOCATION
    // ========================================================

    private int revokeSelectionChallenge(
            UUID identityId,
            Instant now
    ) {

        Optional<SessionSelectionChallenge> optionalChallenge =
                challengeRepository
                        .findActiveByIdentityIdForUpdate(
                                identityId
                        );

        if (optionalChallenge.isEmpty()) {

            return 0;
        }

        SessionSelectionChallenge challenge =
                optionalChallenge.get();

        entityManager.refresh(
                challenge,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!challenge.isActive()) {

            return 0;
        }

        challenge.revoke(now);

        return 1;
    }


    // ========================================================
    // IDENTITY LOCKING
    // ========================================================

    private AuthIdentity lockIdentity(UUID identityId) {

        // Do not refresh this entity here.
        // The calling transaction may have already changed
        // its account status or other security-related fields.

        return identityRepository
                .findByIdForUpdate(identityId)
                .orElseThrow(() ->
                        new AveraException(
                                AveraException.Kind.NOT_FOUND,
                                "IDENTITY_NOT_FOUND",
                                "Identity not found."
                        )
                );
    }


    private Instant currentTime() {

        return clock.instant()
                .truncatedTo(ChronoUnit.MICROS);
    }
}