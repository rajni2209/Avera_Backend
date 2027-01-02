package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.RefreshToken;
import com.avera.auth.internal.entity.SessionStatus;
import com.avera.auth.internal.entity.SessionRevocationReason;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;
import com.avera.auth.internal.repository.RefreshTokenRepository;
import com.avera.auth.internal.entity.SessionSelectionChallenge;

import com.avera.auth.internal.repository
        .SessionSelectionChallengeRepository;

import com.avera.common.api.AveraException;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

@Service
@Transactional(isolation = Isolation.READ_COMMITTED)
public class SessionCreationService {

    private final AuthIdentityRepository identityRepository;

    private final PasswordCredentialRepository credentialRepository;

    private final AuthSessionRepository sessionRepository;

    private final RefreshTokenRepository refreshTokenRepository;

    private final SessionTokenService tokenService;

    private final SessionProperties properties;

    private final SessionSelectionChallengeRepository challengeRepository;

    private final Clock clock;


    public SessionCreationService(
            AuthIdentityRepository identityRepository,
            PasswordCredentialRepository credentialRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            SessionTokenService tokenService,
            SessionProperties properties,
            SessionSelectionChallengeRepository challengeRepository,
            @Qualifier("otpClock") Clock clock
    ) {

        this.identityRepository = identityRepository;
        this.credentialRepository = credentialRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.tokenService = tokenService;
        this.properties = properties;
        this.challengeRepository = challengeRepository;
        this.clock = clock;
    }


    // ========================================================
    // CUSTOMER SESSION CREATION
    // ========================================================

    public SessionCreationResult createCustomerSession(
            UUID identityId,
            String deviceName
    ) {

        Objects.requireNonNull(identityId);

        String normalizedDeviceName =
                normalizeDeviceName(deviceName);

        AuthIdentity identity =
                lockEligibleIdentity(
                        identityId,
                        IdentityType.CUSTOMER
                );

        Instant now = currentTime();

        List<AuthSession> activeSessions =
                loadUsableSessions(identityId, now);

        for (AuthSession session : activeSessions) {

            revokeSession(
                    session,
                    SessionRevocationReason.SESSION_REPLACED,
                    now
            );
        }

        // Release the previous active session slot.
        sessionRepository.flush();

        CreatedSession createdSession =
                createSession(
                        identity,
                        1,
                        normalizedDeviceName,
                        properties.customer(),
                        now
                );

        return SessionCreationResult.created(createdSession);
    }


    // ========================================================
    // STAFF SESSION CREATION
    // ========================================================

    public SessionCreationResult createStaffSession(
            UUID identityId,
            long verifiedCredentialVersion,
            String deviceName
    ) {

        Objects.requireNonNull(identityId);

        String normalizedDeviceName =
                normalizeDeviceName(deviceName);

        AuthIdentity identity =
                lockEligibleIdentity(
                        identityId,
                        IdentityType.STAFF
                );

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(identityId)
                        .orElseThrow(this::invalidAuthentication);

        if (credential.isMustChangePassword()) {

            throw new AveraException(
                    AveraException.Kind.FORBIDDEN,
                    "PASSWORD_CHANGE_REQUIRED",
                    "Password change is required."
            );
        }

        if (verifiedCredentialVersion < 1
                || credential.getCredentialVersion()
                != verifiedCredentialVersion) {

            throw invalidAuthentication();
        }

        Instant now = currentTime();

        List<AuthSession> activeSessions =
                loadUsableSessions(identityId, now);

        if (activeSessions.size()
                >= properties.staff().maxActiveSessions()) {

            List<ActiveSessionView> views =
                    activeSessions.stream()
                            .map(session ->
                                    ActiveSessionView.from(
                                            session,
                                            now
                                    )
                            )
                            .toList();

            SessionSelectionRequired challenge =
                    issueSelectionChallenge(
                            identityId,
                            credential.getCredentialVersion(),
                            normalizedDeviceName,
                            now
                    );

            return SessionCreationResult.limitReached(
                    views,
                    challenge
            );
        }

        invalidateActiveSelectionChallenge(identityId, now);

        int availableSlot =
                findAvailableStaffSlot(activeSessions);

        // Release any slots occupied by expired sessions.
        sessionRepository.flush();

        CreatedSession createdSession =
                createSession(
                        identity,
                        availableSlot,
                        normalizedDeviceName,
                        properties.staff(),
                        now
                );

        return SessionCreationResult.created(createdSession);
    }


    // ========================================================
    // IDENTITY VALIDATION
    // ========================================================

    private AuthIdentity lockEligibleIdentity(
            UUID identityId,
            IdentityType expectedType
    ) {

        AuthIdentity identity =
                identityRepository
                        .findByIdForUpdate(identityId)
                        .orElseThrow(this::invalidAuthentication);

        if (!identity.isActive()
                || identity.getIdentityType() != expectedType) {

            throw invalidAuthentication();
        }

        return identity;
    }


    // ========================================================
    // SESSION LOADING AND EXPIRATION
    // ========================================================

    List<AuthSession> loadUsableSessions(
            UUID identityId,
            Instant now
    ) {

        List<AuthSession> activeSessions =
                sessionRepository
                        .findByIdentityAndStatusForUpdate(
                                identityId,
                                SessionStatus.ACTIVE
                        );

        List<AuthSession> usableSessions =
                new ArrayList<>();

        for (AuthSession session : activeSessions) {

            if (session.isExpiredAt(now)) {

                expireSession(session, now);

            } else if (session.isUsableAt(now)) {

                usableSessions.add(session);

            } else {

                throw new IllegalStateException(
                        "Invalid authentication session state."
                );
            }
        }

        return usableSessions;
    }


    private void expireSession(
            AuthSession session,
            Instant now
    ) {

        session.expire(now);

        refreshTokenRepository
                .findActiveBySessionIdForUpdate(
                        session.getId()
                )
                .ifPresent(token -> {

                    if (token.isExpiredAt(now)) {

                        token.expire(now);

                    } else {

                        token.revoke(now);
                    }
                });
    }


    // ========================================================
    // SESSION REVOCATION
    // ========================================================

    void revokeSession(
            AuthSession session,
            SessionRevocationReason reason,
            Instant now
    ) {

        session.revoke(reason, now);

        refreshTokenRepository
                .findActiveBySessionIdForUpdate(
                        session.getId()
                )
                .ifPresent(token -> token.revoke(now));
    }


    // ========================================================
    // SLOT ALLOCATION
    // ========================================================

    private int findAvailableStaffSlot(
            List<AuthSession> activeSessions
    ) {

        for (int slot = 1;
             slot <= properties.staff().maxActiveSessions();
             slot++) {

            int candidate = slot;

            boolean occupied =
                    activeSessions.stream()
                            .anyMatch(session ->
                                    session.getSessionSlot()
                                            == candidate
                            );

            if (!occupied) {

                return slot;
            }
        }

        throw new IllegalStateException(
                "No staff session slot is available."
        );
    }


    // ========================================================
    // SESSION AND REFRESH TOKEN PERSISTENCE
    // ========================================================

    CreatedSession createSession(
            AuthIdentity identity,
            int slot,
            String deviceName,
            SessionProperties.SessionPolicy policy,
            Instant now
    ) {

        Instant absoluteExpiresAt =
                now.plus(policy.absoluteTimeout())
                        .truncatedTo(ChronoUnit.MICROS);

        Instant idleExpiresAt =
                now.plus(policy.idleTimeout())
                        .truncatedTo(ChronoUnit.MICROS);

        if (idleExpiresAt.isAfter(absoluteExpiresAt)) {

            idleExpiresAt = absoluteExpiresAt;
        }

        GeneratedSessionToken generatedToken =
                tokenService.generateRefreshToken();

        AuthSession session =
                sessionRepository.saveAndFlush(
                        AuthSession.create(
                                identity.getId(),
                                identity.getIdentityType(),
                                slot,
                                deviceName,
                                now,
                                idleExpiresAt,
                                absoluteExpiresAt
                        )
                );

        refreshTokenRepository.saveAndFlush(
                RefreshToken.create(
                        session.getId(),
                        generatedToken.tokenHash(),
                        now,
                        idleExpiresAt
                )
        );

        return new CreatedSession(
                session.getId(),
                identity.getId(),
                identity.getIdentityType(),
                generatedToken.tokenValue(),
                now,
                idleExpiresAt,
                absoluteExpiresAt
        );
    }

    private SessionSelectionRequired issueSelectionChallenge(
            UUID identityId,
            long credentialVersion,
            String deviceName,
            Instant now
    ) {

        invalidateActiveSelectionChallenge(
                identityId,
                now
        );

        GeneratedSessionToken generated =
                tokenService.generateSessionSelectionToken();

        Instant expiresAt =
                now.plus(properties.selectionChallengeValidity())
                        .truncatedTo(ChronoUnit.MICROS);

        SessionSelectionChallenge challenge =
                SessionSelectionChallenge.create(
                        identityId,
                        generated.tokenHash(),
                        credentialVersion,
                        deviceName,
                        now,
                        expiresAt
                );

        challengeRepository.saveAndFlush(challenge);

        return new SessionSelectionRequired(
                generated.tokenValue(),
                now,
                expiresAt
        );
    }


    private void invalidateActiveSelectionChallenge(
            UUID identityId,
            Instant now
    ) {

        challengeRepository
                .findActiveByIdentityIdForUpdate(identityId)
                .ifPresent(challenge -> {

                    if (challenge.isExpiredAt(now)) {

                        challenge.expire(now);

                    } else {

                        challenge.revoke(now);
                    }
                });

        // Release the unique active challenge constraint.
        challengeRepository.flush();
    }

    // ========================================================
    // VALIDATION HELPERS
    // ========================================================

    private String normalizeDeviceName(String deviceName) {

        if (deviceName == null) {

            return null;
        }

        String normalized = deviceName.strip();

        if (normalized.isBlank()
                || normalized.length() > 150
                || normalized.codePoints()
                .anyMatch(Character::isISOControl)) {

            throw new AveraException(
                    AveraException.Kind.BAD_REQUEST,
                    "INVALID_DEVICE_NAME",
                    "Invalid device name."
            );
        }

        return normalized;
    }


    Instant currentTime() {

        return clock.instant()
                .truncatedTo(ChronoUnit.MICROS);
    }


    private AveraException invalidAuthentication() {

        return new AveraException(
                AveraException.Kind.UNAUTHORIZED,
                "INVALID_CREDENTIALS",
                "Invalid authentication credentials."
        );
    }
}