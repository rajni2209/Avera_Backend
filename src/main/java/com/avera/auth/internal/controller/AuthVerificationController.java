package com.avera.auth.internal.controller;

import com.avera.auth.api.AuthAuthorities;
import com.avera.auth.api.AveraPrincipal;

import com.avera.auth.internal.dto.AuthenticatedIdentityResponse;

import com.avera.common.api.ClientAddressResolver;

import jakarta.servlet.http.HttpServletRequest;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Set;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class AuthVerificationController {

    private final ClientAddressResolver clientAddressResolver;


    @GetMapping("/me")
    public ResponseEntity<AuthenticatedIdentityResponse> currentIdentity(

            @AuthenticationPrincipal AveraPrincipal principal,

            Authentication authentication,

            HttpServletRequest request
    ) {

        return authenticatedResponse(
                principal,
                authentication,
                request
        );
    }


    @GetMapping("/verification/customer")
    public ResponseEntity<AuthenticatedIdentityResponse> verifyCustomer(

            @AuthenticationPrincipal AveraPrincipal principal,

            Authentication authentication,

            HttpServletRequest request
    ) {

        return authenticatedResponse(
                principal,
                authentication,
                request
        );
    }


    @GetMapping("/verification/staff")
    public ResponseEntity<AuthenticatedIdentityResponse> verifyStaff(

            @AuthenticationPrincipal AveraPrincipal principal,

            Authentication authentication,

            HttpServletRequest request
    ) {

        return authenticatedResponse(
                principal,
                authentication,
                request
        );
    }


    @GetMapping("/verification/staff-create")
    public ResponseEntity<AuthenticatedIdentityResponse> verifyStaffCreationPermission(

            @AuthenticationPrincipal AveraPrincipal principal,

            Authentication authentication,

            HttpServletRequest request
    ) {

        return authenticatedResponse(
                principal,
                authentication,
                request
        );
    }


    @GetMapping("/verification/customer-profile")
    public ResponseEntity<AuthenticatedIdentityResponse> verifyCustomerProfilePermission(

            @AuthenticationPrincipal AveraPrincipal principal,

            Authentication authentication,

            HttpServletRequest request
    ) {

        return authenticatedResponse(
                principal,
                authentication,
                request
        );
    }


    private ResponseEntity<AuthenticatedIdentityResponse> authenticatedResponse(

            AveraPrincipal principal,

            Authentication authentication,

            HttpServletRequest request
    ) {

        clientAddressResolver.requireLoopback(request);


        Set<String> permissions =
                authentication.getAuthorities()

                        .stream()

                        .map(GrantedAuthority::getAuthority)

                        .filter(authority ->
                                authority.startsWith(
                                        AuthAuthorities.PERMISSION_PREFIX
                                )
                        )

                        .map(authority ->
                                authority.substring(
                                        AuthAuthorities.PERMISSION_PREFIX.length()
                                )
                        )

                        .collect(Collectors.toUnmodifiableSet());


        AuthenticatedIdentityResponse response =
                new AuthenticatedIdentityResponse(
                        principal.identityId(),
                        principal.identityType(),
                        principal.sessionId(),
                        permissions
                );


        return ResponseEntity.ok()

                .cacheControl(CacheControl.noStore())

                .body(response);
    }
}