package com.avera.customer.internal.controller;

import com.avera.customer.internal.dto.CustomerOtpVerificationResponse;
import com.avera.customer.internal.dto.OtpVerifyRequest;
import com.avera.customer.internal.service.CustomerSessionLoginService;
import com.avera.common.api.ClientAddressResolver;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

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

    private final CustomerSessionLoginService loginService;
    private final ClientAddressResolver clientAddressResolver;

    @PostMapping(
            value = "/verify",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<CustomerOtpVerificationResponse> verifyOtp(
            @Valid @RequestBody OtpVerifyRequest request,
            HttpServletRequest servletRequest
    ) {

        var address = clientAddressResolver.requireLoopback(
                servletRequest
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(loginService.login(request, address));
    }
}