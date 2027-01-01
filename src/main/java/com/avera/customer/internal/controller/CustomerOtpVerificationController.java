package com.avera.customer.internal.controller;

import com.avera.customer.internal.dto.CustomerLoginResult;
import com.avera.customer.internal.dto.CustomerOtpVerificationResponse;
import com.avera.customer.internal.dto.OtpVerifyRequest;
import com.avera.auth.api.AccessToken;
import com.avera.auth.api.CustomerAccessTokenIssuer;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.customer.internal.service.CustomerLoginService;

import com.avera.common.api.ClientAddressResolver;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;

import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.InetAddress;

@RestController
@RequestMapping("/api/v1/auth/customer/otp")
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
@ConditionalOnProperty(
        prefix = "avera.auth.otp",
        name = "http-enabled",
        havingValue = "true"
)
public class CustomerOtpVerificationController {

    private final CustomerLoginService customerLoginService;

    private final ClientAddressResolver clientAddressResolver;

    private final CustomerAccessTokenIssuer customerAccessTokenIssuer;


    @PostMapping(
            value = "/verify",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<CustomerOtpVerificationResponse> verifyOtp(

            @Valid @RequestBody OtpVerifyRequest request,

            HttpServletRequest servletRequest
    ) {

        InetAddress clientAddress =
                clientAddressResolver.requireLoopback(
                        servletRequest
                );


        CustomerLoginResult result =
                customerLoginService.login(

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


        AccessToken accessToken =
                customerAccessTokenIssuer.issueForCustomer(
                        authentication
                );


        CustomerOtpVerificationResponse response =
                new CustomerOtpVerificationResponse(

                        "OTP_VERIFIED",

                        result.newCustomer(),

                        result.profileCompleted(),

                        false,

                        accessToken.tokenValue(),

                        "Bearer",

                        accessToken.expiresInSeconds()
                );


        return ResponseEntity.ok()

                .cacheControl(CacheControl.noStore())

                .body(response);


    }
}