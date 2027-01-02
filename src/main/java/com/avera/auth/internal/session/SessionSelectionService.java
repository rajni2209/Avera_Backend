package com.avera.auth.internal.session;

import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.SessionRevocationReason;
import com.avera.auth.internal.entity.SessionSelectionChallenge;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;
import com.avera.auth.internal.repository.SessionSelectionChallengeRepository;

import com.avera.common.api.AveraException;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@Transactional(isolation = Isolation.READ_COMMITTED)
public class SessionSelectionService {

    private final AuthIdentityRepository identityRepository;

    private final PasswordCredentialRepository credentialRepository;

    private final AuthSessionRepository sessionRepository;

    private final SessionSelectionChallengeRepository challengeRepository;

    private final SessionTokenService tokenService;

    private final SessionCreationService sessionCreationService;

    private final SessionProperties properties;

    private final EntityManager entityManager;


    public SessionSelectionService(
            AuthIdentityRepository identityRepository,
            PasswordCredentialRepository credentialRepository,
            AuthSessionRepository sessionRepository,
            SessionSelectionChallengeRepository challengeRepository,
            SessionTokenService tokenService,
            SessionCreationService sessionCreationService,
            SessionProperties properties,
            EntityManager entityManager
    ) {

        this.identityRepository = identityRepository;
        this.credentialRepository = credentialRepository;
        this.sessionRepository = sessionRepository;
        this.challengeRepository = challengeRepository;
        this.tokenService = tokenService;
        this.sessionCreationService = sessionCreationService;
        this.properties = properties;
        this.entityManager = entityManager;
    }


    // ========================================================
    // COMPLETE SESSION SELECTION
    // ========================================================

    public CreatedSession completeSelection(
            String sessionManagementToken,
            UUID selectedSessionId
    ) {

        if (selectedSessionId == null) {

            throw new AveraException(
                    AveraException.Kind.BAD_REQUEST,
                    "SESSION_SELECTION_REQUIRED",
                    "A session must be selected."
            );
        }

        ChallengeRoute route =
                resolveChallengeRoute(sessionManagementToken);

        AuthIdentity identity =
                lockEligibleStaffIdentity(route.identityId());

        PasswordCredential credential =
                lockEligibleCredential(identity.getId());

        Instant now =
                sessionCreationService.currentTime();

        List<AuthSession> usableSessions =
                sessionCreationService.loadUsableSessions(
                        identity.getId(),
                        now
                );

        SessionSelectionChallenge challenge =
                lockChallenge(route);

        validateChallenge(
                challenge,
                credential,
                now
        );

        AuthSession selectedSession =
                usableSessions.stream()
                        .filter(session ->
                                session.getId()
                                        .equals(selectedSessionId)
                        )
                        .findFirst()
                        .orElseThrow(this::invalidSelectedSession);

        int replacementSlot =
                selectedSession.getSessionSlot();

        // Consume the challenge before replacement.
        challenge.consume(
                now,
                credential.getCredentialVersion()
        );

        // Revoke only the session explicitly selected by staff.
        sessionCreationService.revokeSession(
                selectedSession,
                SessionRevocationReason.SESSION_REPLACED,
                now
        );

        // Release the selected active slot before insertion.
        sessionRepository.flush();

        return sessionCreationService.createSession(
                identity,
                replacementSlot,
                challenge.getDeviceName(),
                properties.staff(),
                now
        );
    }


    // ========================================================
    // CANCEL SESSION SELECTION
    // ========================================================

    public void cancelSelection(
            String sessionManagementToken
    ) {

        ChallengeRoute route =
                resolveChallengeRoute(sessionManagementToken);

        AuthIdentity identity =
                lockEligibleStaffIdentity(route.identityId());

        PasswordCredential credential =
                lockEligibleCredential(identity.getId());

        SessionSelectionChallenge challenge =
                lockChallenge(route);

        Instant now =
                sessionCreationService.currentTime();

        validateChallenge(
                challenge,
                credential,
                now
        );

        challenge.revoke(now);

        challengeRepository.flush();
    }


    // ========================================================
    // INITIAL TOKEN LOOKUP
    // ========================================================

    private ChallengeRoute resolveChallengeRoute(
            String sessionManagementToken
    ) {

        byte[] tokenHash =
                tokenService.hashSessionSelectionToken(
                        sessionManagementToken
                ).orElseThrow(this::invalidChallenge);

        SessionSelectionChallenge challenge =
                challengeRepository
                        .findByTokenHash(tokenHash)
                        .orElseThrow(this::invalidChallenge);

        ChallengeRoute route =
                new ChallengeRoute(
                        challenge.getId(),
                        challenge.getIdentityId()
                );

        // The initial lookup is used only to determine routing.
        // Detach it so its state cannot be reused after waiting
        // for the identity lock.
        entityManager.detach(challenge);

        return route;
    }


    // ========================================================
    // IDENTITY AND CREDENTIAL LOCKING
    // ========================================================

    private AuthIdentity lockEligibleStaffIdentity(
            UUID identityId
    ) {

        AuthIdentity identity =
                identityRepository
                        .findByIdForUpdate(identityId)
                        .orElseThrow(this::invalidChallenge);

        entityManager.refresh(
                identity,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!identity.isActive()
                || identity.getIdentityType()
                != IdentityType.STAFF) {

            throw invalidChallenge();
        }

        return identity;
    }


    private PasswordCredential lockEligibleCredential(
            UUID identityId
    ) {

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(identityId)
                        .orElseThrow(this::invalidChallenge);

        entityManager.refresh(
                credential,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (credential.isMustChangePassword()) {

            throw invalidChallenge();
        }

        return credential;
    }


    private SessionSelectionChallenge lockChallenge(
            ChallengeRoute route
    ) {

        SessionSelectionChallenge challenge =
                challengeRepository
                        .findByIdForUpdate(route.challengeId())
                        .orElseThrow(this::invalidChallenge);

        entityManager.refresh(
                challenge,
                LockModeType.PESSIMISTIC_WRITE
        );

        if (!challenge.getIdentityId()
                .equals(route.identityId())) {

            throw invalidChallenge();
        }

        return challenge;
    }


    // ========================================================
    // CHALLENGE VALIDATION
    // ========================================================

    private void validateChallenge(
            SessionSelectionChallenge challenge,
            PasswordCredential credential,
            Instant now
    ) {

        if (!challenge.isUsableAt(
                now,
                credential.getCredentialVersion()
        )) {

            throw invalidChallenge();
        }
    }


    // ========================================================
    // ERROR HANDLING
    // ========================================================

    private AveraException invalidChallenge() {

        return new AveraException(
                AveraException.Kind.UNAUTHORIZED,
                "INVALID_SESSION_SELECTION_TOKEN",
                "Invalid or expired session selection token."
        );
    }


    private AveraException invalidSelectedSession() {

        return new AveraException(
                AveraException.Kind.CONFLICT,
                "SESSION_SELECTION_UNAVAILABLE",
                "The selected session is no longer available."
        );
    }


    private record ChallengeRoute(
            UUID challengeId,
            UUID identityId
    ) {
    }
}