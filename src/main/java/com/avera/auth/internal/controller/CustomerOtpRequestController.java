package com.avera.auth.internal.controller;

import com.avera.auth.internal.dto.OtpRequest;
import com.avera.auth.internal.dto.OtpRequestResponse;
import com.avera.auth.internal.otp.OtpRequestReceipt;
import com.avera.auth.internal.otp.OtpService;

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
public class CustomerOtpRequestController {

    private final OtpService otpService;

    private final ClientAddressResolver clientAddressResolver;


    @PostMapping(
            value = "/request",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<OtpRequestResponse> requestOtp(

            @Valid @RequestBody OtpRequest request,

            HttpServletRequest servletRequest
    ) {

        InetAddress clientAddress =
                clientAddressResolver.requireLoopback(
                        servletRequest
                );


        OtpRequestReceipt receipt =
                otpService.requestCustomerOtp(

                        request.mobileNumber(),

                        clientAddress
                );


        return ResponseEntity
                .accepted()
                .cacheControl(CacheControl.noStore())
                .body(OtpRequestResponse.from(receipt));
    }
}