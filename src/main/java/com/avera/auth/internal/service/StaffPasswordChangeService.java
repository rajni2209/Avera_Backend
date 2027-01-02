package com.avera.auth.internal.service;

import com.avera.auth.api.IdentityStatus;

import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffLoginRequest;
import com.avera.auth.internal.dto.StaffPasswordChangeRequest;
import com.avera.auth.internal.dto.StaffPasswordChangeResult;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.PasswordCredential;

import com.avera.auth.internal.password.StaffPasswordService;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;

import com.avera.common.api.AveraException;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.net.InetAddress;
import com.avera.auth.internal.session.SessionRevocationService;

import com.avera.auth.internal.entity.SessionRevocationReason;

@Service
public class StaffPasswordChangeService {

    private final StaffAuthenticationService authenticationService;

    private final AuthIdentityRepository identityRepository;

    private final PasswordCredentialRepository credentialRepository;

    private final StaffPasswordService passwordService;

    private final Clock clock;

    private final SessionRevocationService sessionRevocationService;

    public StaffPasswordChangeService(

            StaffAuthenticationService authenticationService,

            AuthIdentityRepository identityRepository,

            PasswordCredentialRepository credentialRepository,

            StaffPasswordService passwordService,

            @Qualifier("otpClock") Clock clock, SessionRevocationService sessionRevocationService
    ) {

        this.authenticationService = authenticationService;

        this.identityRepository = identityRepository;

        this.credentialRepository = credentialRepository;

        this.passwordService = passwordService;

        this.clock = clock;
        this.sessionRevocationService = sessionRevocationService;
    }


    @Transactional(isolation = Isolation.READ_COMMITTED)
    public StaffPasswordChangeResult changePassword(

            InetAddress clientAddress,

            StaffPasswordChangeRequest request
    ) {

        // 1. Validate request.

        if (request == null) {

            throw new AveraException(

                    AveraException.Kind.BAD_REQUEST,

                    "INVALID_PASSWORD_CHANGE_REQUEST",

                    "Password change details are required."
            );
        }


        // 2. Lock account and verify current password.

        StaffAuthenticationResult authentication =
                authenticationService.authenticateForPasswordChange(

                        clientAddress,

                        new StaffLoginRequest(

                                request.identifier(),

                                request.currentPassword()
                        )
                );


        // 3. Require mandatory password-change status.

        if (!authentication.requiresPasswordChange()) {

            throw new AveraException(

                    AveraException.Kind.FORBIDDEN,

                    "PASSWORD_CHANGE_NOT_REQUIRED",

                    "Mandatory password change is not required."
            );
        }


        // 4. Retrieve the already locked identity.

        AuthIdentity identity = identityRepository

                .findById(authentication.identityId())

                .orElseThrow(this::accountUnavailable);


        // 5. Retrieve the already locked credential.

        PasswordCredential credential =
                credentialRepository

                        .findById(authentication.identityId())

                        .orElseThrow(this::accountUnavailable);


        // 6. Validate account state.

        if (!identity.isStaff()

                || (!identity.isActive()
                && !identity.isPendingActivation())

                || !credential.isMustChangePassword()) {

            throw accountUnavailable();
        }


        // 7. Prevent reuse of the current password.

        if (passwordService.matches(

                request.newPassword(),

                credential.getPasswordHash()
        )) {

            throw new AveraException(

                    AveraException.Kind.BAD_REQUEST,

                    "PASSWORD_REUSE_NOT_ALLOWED",

                    "The new password must differ "
                            + "from the current password."
            );
        }


        // 8. Validate and encode the new password.

        String encodedPassword =
                passwordService.encodeNewPassword(
                        request.newPassword()
                );


        Instant now = clock.instant();


        // 9. Replace password credentials.

        credential.changePassword(

                encodedPassword,

                now
        );


        sessionRevocationService.revokeAllSessions(
                identity.getId(),
                SessionRevocationReason.PASSWORD_CHANGED
        );

        // 10. Activate newly provisioned staff.

        if (identity.isPendingActivation()) {

            identity.activateAfterPasswordChange(now);
        }


        // 11. Return password change result.

        return new StaffPasswordChangeResult(

                identity.getId(),

                identity.getStatus(),

                credential.isMustChangePassword(),

                now
        );
    }


    private AveraException accountUnavailable() {

        return new AveraException(

                AveraException.Kind.FORBIDDEN,

                "STAFF_ACCOUNT_UNAVAILABLE",

                "This staff account is unavailable."
        );
    }
}