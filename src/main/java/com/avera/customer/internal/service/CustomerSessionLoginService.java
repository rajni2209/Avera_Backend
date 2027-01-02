package com.avera.customer.internal.service;

import com.avera.auth.api.CustomerAccessTokenIssuer;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.api.SessionTokens;

import com.avera.customer.internal.dto.CustomerLoginResult;
import com.avera.customer.internal.dto.CustomerOtpVerificationResponse;
import com.avera.customer.internal.dto.OtpVerifyRequest;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;

@Service
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class CustomerSessionLoginService {

    private final CustomerLoginService loginService;
    private final CustomerAccessTokenIssuer tokenIssuer;

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public CustomerOtpVerificationResponse login(
            OtpVerifyRequest request,
            InetAddress clientAddress
    ) {

        CustomerLoginResult result = loginService.login(
                request.challengeId(),
                request.otp(),
                clientAddress
        );

        CustomerAuthenticationResult authentication =
                new CustomerAuthenticationResult(
                        result.identityId(),
                        result.newCustomer(),
                        result.authenticatedAt()
                );

        SessionTokens tokens = tokenIssuer.issueForCustomer(
                authentication,
                request.deviceName()
        );

        return CustomerOtpVerificationResponse.from(
                result,
                tokens
        );
    }
}