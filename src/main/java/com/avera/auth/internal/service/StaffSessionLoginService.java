package com.avera.auth.internal.service;

import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.auth.internal.dto.StaffLoginRequest;
import com.avera.auth.internal.dto.StaffLoginResponse;

import com.avera.auth.internal.session.SessionCreationResult;
import com.avera.auth.internal.session.SessionCreationService;
import com.avera.auth.internal.session.SessionTokensFactory;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;

@Service
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class StaffSessionLoginService {

    private final StaffAuthenticationService authenticationService;
    private final SessionCreationService sessionCreationService;
    private final SessionTokensFactory tokensFactory;

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public StaffLoginResponse login(
            InetAddress clientAddress,
            StaffLoginRequest request
    ) {

        StaffAuthenticationResult authentication =
                authenticationService.authenticateForSession(
                        clientAddress,
                        request
                );

        if (authentication.requiresPasswordChange()) {

            return StaffLoginResponse.passwordChangeRequired();
        }

        if (authentication.status()
                != StaffAuthenticationStatus.PASSWORD_VERIFIED) {

            throw new IllegalStateException(
                    "Unsupported authentication result."
            );
        }

        SessionCreationResult result =
                sessionCreationService.createStaffSession(
                        authentication.identityId(),
                        authentication.credentialVersion(),
                        request.deviceName()
                );

        if (result.isSessionLimitReached()) {

            return StaffLoginResponse.selectionRequired(
                    result
            );
        }

        return StaffLoginResponse.authenticated(
                tokensFactory.from(result.session())
        );
    }
}