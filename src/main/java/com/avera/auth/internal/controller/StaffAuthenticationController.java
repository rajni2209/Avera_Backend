package com.avera.auth.internal.controller;

import com.avera.auth.api.AccessToken;

import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.auth.internal.dto.StaffLoginRequest;
import com.avera.auth.internal.dto.StaffLoginResponse;
import com.avera.auth.internal.dto.StaffPasswordChangeRequest;
import com.avera.auth.internal.dto.StaffPasswordChangeResult;
import com.avera.auth.internal.dto.StaffPasswordChangeResponse;

import com.avera.auth.internal.jwt.JwtTokenService;

import com.avera.auth.internal.service.StaffAuthenticationService;
import com.avera.auth.internal.service.StaffPasswordChangeService;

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

import java.net.InetAddress;

@RestController
@RequestMapping("/api/v1/auth/staff")
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
@ConditionalOnProperty(
        prefix = "avera.auth.staff-login",
        name = "http-enabled",
        havingValue = "true"
)
public class StaffAuthenticationController {

    private final StaffAuthenticationService authenticationService;

    private final StaffPasswordChangeService passwordChangeService;

    private final ClientAddressResolver clientAddressResolver;

    private final JwtTokenService tokenService;


    @PostMapping(
            value = "/login",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<StaffLoginResponse> login(

            @Valid @RequestBody StaffLoginRequest request,

            HttpServletRequest servletRequest
    ) {

        InetAddress clientAddress =
                clientAddressResolver.requireLoopback(
                        servletRequest
                );


        StaffAuthenticationResult result =
                authenticationService.authenticate(
                        clientAddress,
                        request
                );


        AccessToken accessToken = null;


        if (result.status()
                == StaffAuthenticationStatus.PASSWORD_VERIFIED) {

            accessToken =
                    tokenService.issueForStaff(result);
        }


        return ResponseEntity.ok()

                .cacheControl(CacheControl.noStore())

                .body(
                        StaffLoginResponse.from(
                                result,
                                accessToken
                        )
                );
    }


    @PostMapping(
            value = "/password/change",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<StaffPasswordChangeResponse> changePassword(

            @Valid @RequestBody StaffPasswordChangeRequest request,

            HttpServletRequest servletRequest
    ) {

        InetAddress clientAddress =
                clientAddressResolver.requireLoopback(
                        servletRequest
                );


        StaffPasswordChangeResult result =
                passwordChangeService.changePassword(
                        clientAddress,
                        request
                );


        return ResponseEntity.ok()

                .cacheControl(CacheControl.noStore())

                .body(StaffPasswordChangeResponse.from(result));
    }
}