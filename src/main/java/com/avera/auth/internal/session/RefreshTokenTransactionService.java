package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.RefreshToken;
import com.avera.auth.internal.entity.SessionRevocationReason;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;
import com.avera.auth.internal.repository.RefreshTokenRepository;

import com.avera.common.api.AveraException;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.security.MessageDigest;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import java.util.UUID;

@Service
public class RefreshTokenTransactionService {

    private final AuthIdentityRepository identityRepository;

    private final PasswordCredentialRepository credentialRepository;

    private final AuthSessionRepository sessionRepository;

    private final RefreshTokenRepository refreshTokenRepository;

    private final SessionTokenService tokenService;

    private final SessionProperties properties;

    private final EntityManager entityManager;

    private final Clock clock;


    public RefreshTokenTransactionService(
            AuthIdentityRepository identityRepository,
            PasswordCredentialRepository credentialRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            SessionTokenService tokenService,
            SessionProperties properties,
            EntityManager entityManager,
            @Qualifier("otpClock") Clock clock
    ) {

        this.identityRepository = identityRepository;
        this.credentialRepository = credentialRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.tokenService = tokenService;
        this.properties = properties;
        this.entityManager = entityManager;
        this.clock = clock;
    }


    // ========================================================
    // TRANSACTIONAL REFRESH OPERATION
    // ========================================================

    @Transactional(
            propagation = Propagation.REQUIRED,
            isolation = Isolation.READ_COMMITTED
    )
    public RefreshRotationOutcome execute(
            String rawRefreshToken
    ) {

        byte[] tokenHash =
                tokenService.hashRefreshToken(rawRefreshToken)
                        .orElseThrow(this::invalidRefreshToken);

        RefreshRoute route =
                resolveRefreshRoute(tokenHash);

        AuthIdentity identity =
                lockEligibleIdentity(route.identityId());

        validateCredentialEligibility(identity);

        AuthSession session =
                lockSession(route, identity);

        RefreshToken existingToken =
                lockRefreshToken(route, tokenHash);

        Instant now =
                clock.instant()
                        .truncatedTo(ChronoUnit.MICROS);

        if (!session.isUsableAt(now)) {

            throw invalidRefreshToken();
        }

        // Detect replay before normal token eligibility checks.
        if (existingToken.isConsumed()) {

            revokeCompromisedSession(session, now);

            // Do not throw an exception here.
            // Return normally so the transaction commits.
            return RefreshRotationOutcome.reuseDetected();
        }

        if (!existingToken.isUsableAt(now)) {

            throw invalidRefreshToken();
        }

        if (now.isBefore(session.getLastRefreshedAt())) {

            throw invalidRefreshToken();
        }

        return rotateActiveToken(
                identity,
                session,
                existingToken,
                now
        );
    }


    // ========================================================
    // COMPROMISED SESSION REVOCATION
    // ========================================================

    private void revokeCompromisedSession(
            AuthSession session,
            Instant now
    ) {

        session.revoke(
                SessionRevocationReason.REFRESH_TOKEN_REUSE,
                now
        );

        refreshTokenRepository
                .findActiveBySessionIdForUpdate(
                        session.getId()
                )
                .ifPresent(activeToken ->
                        activeToken.revoke(now)
                );

        refreshTokenRepository.flush();

        sessionRepository.flush();
    }


    // ========================================================
    // NORMAL REFRESH TOKEN ROTATION
    // ========================================================

    private RefreshRotationOutcome rotateActiveToken(
            AuthIdentity identity,
            AuthSession session,
            RefreshToken existingToken,
            Instant now
    ) {

        Instant newIdleExpiry =
                calculateIdleExpiry(session, now);

        GeneratedSessionToken generated =
                tokenService.generateRefreshToken();

        RefreshToken replacement =
                RefreshToken.create(
                        session.getId(),
                        generated.tokenHash(),
                        now,
                        newIdleExpiry
                );

        session.refresh(now, newIdleExpiry);

        existingToken.consume(replacement, now);

        // Release the partial unique ACTIVE constraint.
        refreshTokenRepository.flush();

        // The replacement foreign key is deferred.
        refreshTokenRepository.saveAndFlush(replacement);

        RefreshSessionResult result =
                new RefreshSessionResult(
                        session.getId(),
                        identity.getId(),
                        identity.getIdentityType(),
                        generated.tokenValue(),
                        now,
                        session.getIdleExpiresAt(),
                        session.getAbsoluteExpiresAt()
                );

        return RefreshRotationOutcome.rotated(result);
    }


    // ========================================================
    // INITIAL TOKEN ROUTING
    // ========================================================

    private RefreshRoute resolveRefreshRoute(
            byte[] tokenHash
    ) {

        RefreshToken token =
                refreshTokenRepository
                        .findByTokenHash(tokenHash)
                        .orElseThrow(this::invalidRefreshToken);

        AuthSession session =
                sessionRepository
                        .findById(token.getSessionId())
                        .orElseThrow(this::invalidRefreshToken);

        RefreshRoute route =
                new RefreshRoute(
                        token.getId(),
                        session.getId(),
                        session.getIdentityId()
                );

        entityManager.detach(token);

        entityManager.detach(session);

        return route;
    }


    // ========================================================
    // IDENTITY LOCKING
    // ========================================================

    private AuthIdentity lockEligibleIdentity(
            UUID identityId
    ) {

        AuthIdentity identity =
                identityRepository
                        .findByIdForUpdate(identityId)
                        .orElseThrow(this::invalidRefreshToken);

        entityManager.refresh(
                identity,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!identity.isActive()) {

            throw invalidRefreshToken();
        }

        return identity;
    }


    // ========================================================
    // STAFF CREDENTIAL ELIGIBILITY
    // ========================================================

    private void validateCredentialEligibility(
            AuthIdentity identity
    ) {

        if (identity.getIdentityType()
                != IdentityType.STAFF) {

            return;
        }

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(
                                identity.getId()
                        )
                        .orElseThrow(this::invalidRefreshToken);

        entityManager.refresh(
                credential,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (credential.isMustChangePassword()) {

            throw invalidRefreshToken();
        }
    }


    // ========================================================
    // SESSION LOCKING
    // ========================================================

    private AuthSession lockSession(
            RefreshRoute route,
            AuthIdentity identity
    ) {

        AuthSession session =
                sessionRepository
                        .findByIdForUpdate(route.sessionId())
                        .orElseThrow(this::invalidRefreshToken);

        entityManager.refresh(
                session,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!session.getIdentityId()
                .equals(identity.getId())

                || session.getIdentityType()
                != identity.getIdentityType()) {

            throw invalidRefreshToken();
        }

        return session;
    }


    // ========================================================
    // REFRESH TOKEN LOCKING
    // ========================================================

    private RefreshToken lockRefreshToken(
            RefreshRoute route,
            byte[] expectedHash
    ) {

        RefreshToken token =
                refreshTokenRepository
                        .findByIdForUpdate(route.tokenId())
                        .orElseThrow(this::invalidRefreshToken);

        entityManager.refresh(
                token,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!token.getSessionId()
                .equals(route.sessionId())

                || !MessageDigest.isEqual(
                token.getTokenHash(),
                expectedHash
        )) {

            throw invalidRefreshToken();
        }

        return token;
    }


    // ========================================================
    // SESSION EXPIRATION CALCULATION
    // ========================================================

    private Instant calculateIdleExpiry(
            AuthSession session,
            Instant now
    ) {

        SessionProperties.SessionPolicy policy =
                switch (session.getIdentityType()) {

                    case CUSTOMER -> properties.customer();

                    case STAFF -> properties.staff();
                };

        Instant requestedExpiry =
                now.plus(policy.idleTimeout())
                        .truncatedTo(ChronoUnit.MICROS);

        if (requestedExpiry.isBefore(
                session.getIdleExpiresAt()
        )) {

            requestedExpiry =
                    session.getIdleExpiresAt();
        }

        if (requestedExpiry.isAfter(
                session.getAbsoluteExpiresAt()
        )) {

            requestedExpiry =
                    session.getAbsoluteExpiresAt();
        }

        return requestedExpiry;
    }


    // ========================================================
    // ERROR HANDLING
    // ========================================================

    private AveraException invalidRefreshToken() {

        return new AveraException(
                AveraException.Kind.UNAUTHORIZED,
                "INVALID_REFRESH_TOKEN",
                "Invalid or expired refresh token."
        );
    }


    private record RefreshRoute(

            UUID tokenId,

            UUID sessionId,

            UUID identityId

    ) {
    }
}