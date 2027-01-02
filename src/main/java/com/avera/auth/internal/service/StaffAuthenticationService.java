package com.avera.auth.internal.service;

import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.auth.internal.dto.StaffLoginRequest;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.PasswordCredential;

import com.avera.auth.internal.password.StaffPasswordService;
import com.avera.auth.internal.password.TemporaryPasswordGenerator;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;

import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.auth.internal.validation.StaffEmailNormalizer;

import com.avera.auth.internal.ratelimit.StaffLoginRateLimiter;

import java.net.InetAddress;

import com.avera.common.api.AveraException;

import lombok.extern.slf4j.Slf4j;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Optional;

@Slf4j
@Service
public class StaffAuthenticationService {

    private final AuthIdentityRepository identityRepository;

    private final PasswordCredentialRepository credentialRepository;

    private final StaffPasswordService passwordService;

    private final MobileNumberNormalizer mobileNumberNormalizer;

    private final StaffEmailNormalizer emailNormalizer;

    private final Clock clock;

    private final String dummyPasswordHash;

    private final StaffLoginRateLimiter rateLimiter;


    public StaffAuthenticationService(

            AuthIdentityRepository identityRepository,

            PasswordCredentialRepository credentialRepository,

            StaffPasswordService passwordService,

            MobileNumberNormalizer mobileNumberNormalizer,

            StaffEmailNormalizer emailNormalizer,

            TemporaryPasswordGenerator temporaryPasswordGenerator,

            StaffLoginRateLimiter rateLimiter,

            @Qualifier("otpClock") Clock clock
    ) {

        this.identityRepository = identityRepository;

        this.credentialRepository = credentialRepository;

        this.passwordService = passwordService;

        this.mobileNumberNormalizer = mobileNumberNormalizer;

        this.emailNormalizer = emailNormalizer;

        this.clock = clock;

        this.rateLimiter = rateLimiter;


        // Generate a dummy hash once during application startup.

        this.dummyPasswordHash =
                passwordService.encodeNewPassword(

                        temporaryPasswordGenerator.generate()
                );
    }

    @Transactional(readOnly = true)
    public StaffAuthenticationResult authenticate(

            InetAddress clientAddress,

            StaffLoginRequest request
    ) {

        return authenticateInternal(

                clientAddress,

                request,

                false
        );
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public StaffAuthenticationResult authenticateForSession(
            InetAddress clientAddress,
            StaffLoginRequest request
    ) {

        return authenticateInternal(
                clientAddress,
                request,
                true
        );
    }


    @Transactional(propagation = Propagation.MANDATORY)
    public StaffAuthenticationResult authenticateForPasswordChange(

            InetAddress clientAddress,

            StaffLoginRequest request
    ) {

        return authenticateInternal(

                clientAddress,

                request,

                true
        );
    }


    private StaffAuthenticationResult authenticateInternal(
            InetAddress clientAddress,
            StaffLoginRequest request,
            boolean lockForUpdate
    ) {

        // 1. Apply IP-based rate limiting.
        rateLimiter.checkIp(clientAddress);

        // 2. Validate the incoming request.
        if (request == null) {
            throw invalidCredentials();
        }

        // 3. Resolve the staff identity.
        AuthIdentity identity = findStaffIdentity(
                request.identifier(),
                lockForUpdate
        ).orElse(null);

        // 4. Apply account-based rate limiting.
        rateLimiter.checkAccount(
                identity == null ? null : identity.getId(),
                request.identifier()
        );

        // 5. Handle an unknown account.
        if (identity == null) {
            performDummyPasswordVerification(
                    request.password()
            );

            throw invalidCredentials();
        }

        // 6. Retrieve stored password credentials.
        PasswordCredential credential = (
                lockForUpdate
                        ? credentialRepository.findByIdentityForUpdate(
                        identity.getId()
                )
                        : credentialRepository.findById(
                        identity.getId()
                )
        ).orElse(null);

        if (credential == null) {
            performDummyPasswordVerification(
                    request.password()
            );

            throw invalidCredentials();
        }

        // 7. Verify the submitted password.
        boolean passwordMatches = verifyPassword(
                request.password(),
                credential.getPasswordHash()
        );

        if (!passwordMatches) {
            throw invalidCredentials();
        }

        // 8. Validate identity type and account status.
        if (!identity.isStaff()) {
            throw invalidCredentials();
        }

        IdentityStatus identityStatus = identity.getStatus();

        if (identityStatus != IdentityStatus.ACTIVE
                && identityStatus != IdentityStatus.PENDING_ACTIVATION) {

            throw invalidCredentials();
        }

        // 9. Check mandatory password-change requirement.
        boolean mustChangePassword =
                credential.isMustChangePassword();

        if (identityStatus == IdentityStatus.PENDING_ACTIVATION
                && !mustChangePassword) {

            log.warn(
                    "Inconsistent pending staff credential state"
            );

            throw invalidCredentials();
        }

        // 10. Determine authentication outcome.
        StaffAuthenticationStatus authenticationStatus =
                mustChangePassword
                        ? StaffAuthenticationStatus.PASSWORD_CHANGE_REQUIRED
                        : StaffAuthenticationStatus.PASSWORD_VERIFIED;

        // 11. Return internal authentication result.
        return new StaffAuthenticationResult(
                identity.getId(),
                authenticationStatus,
                clock.instant(),
                credential.getCredentialVersion()
        );
    }


    private Optional<AuthIdentity> findStaffIdentity(

            String identifier,

            boolean lockForUpdate
    ) {

        if (identifier == null

                || identifier.isBlank()

                || identifier.length() > 254) {

            return Optional.empty();
        }


        try {

            if (identifier.contains("@")) {

                String email =
                        emailNormalizer.normalize(
                                identifier
                        );

                return lockForUpdate

                        ? identityRepository
                        .findByEmailForUpdate(
                                IdentityType.STAFF,
                                email
                        )

                        : identityRepository
                        .findByIdentityTypeAndEmail(
                                IdentityType.STAFF,
                                email
                        );
            }


            String mobileNumber =
                    mobileNumberNormalizer.normalize(
                            identifier
                    );


            return lockForUpdate

                    ? identityRepository
                    .findByMobileForUpdate(
                            IdentityType.STAFF,
                            mobileNumber
                    )

                    : identityRepository
                    .findByIdentityTypeAndMobileNumber(
                            IdentityType.STAFF,
                            mobileNumber
                    );

        } catch (AveraException ex) {

            if ("INVALID_EMAIL_ADDRESS".equals(ex.getCode())

                    || "INVALID_MOBILE_NUMBER"
                    .equals(ex.getCode())) {

                return Optional.empty();
            }

            throw ex;
        }
    }


    private boolean verifyPassword(

            String submittedPassword,

            String storedPasswordHash
    ) {

        if (storedPasswordHash == null

                || storedPasswordHash.isBlank()) {

            performDummyPasswordVerification(
                    submittedPassword
            );

            return false;
        }


        try {

            return passwordService.matches(

                    submittedPassword,

                    storedPasswordHash
            );

        } catch (IllegalArgumentException ex) {

            log.warn(
                    "Stored staff password encoding is invalid"
            );

            performDummyPasswordVerification(
                    submittedPassword
            );

            return false;
        }
    }


    private void performDummyPasswordVerification(
            String submittedPassword
    ) {

        passwordService.matches(

                submittedPassword,

                dummyPasswordHash
        );
    }


    private AveraException invalidCredentials() {

        return new AveraException(

                AveraException.Kind.UNAUTHORIZED,

                "INVALID_CREDENTIALS",

                "Invalid login credentials."
        );
    }
}