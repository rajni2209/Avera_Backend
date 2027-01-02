package com.avera.auth.internal.controller;

import com.avera.auth.api.AveraPrincipal;
import com.avera.auth.api.SessionTokens;

import com.avera.auth.internal.dto.RefreshTokenRequest;
import com.avera.auth.internal.session.RefreshTokenRotationService;
import com.avera.auth.internal.session.SessionLogoutService;
import com.avera.auth.internal.session.SessionTokensFactory;

import com.avera.common.api.ClientAddressResolver;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class SessionAuthenticationController {

    private final RefreshTokenRotationService rotationService;
    private final SessionLogoutService logoutService;
    private final SessionTokensFactory tokensFactory;
    private final ClientAddressResolver clientAddressResolver;

    @PostMapping(
            value = "/refresh",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<SessionTokens> refresh(
            @Valid @RequestBody RefreshTokenRequest request,
            HttpServletRequest servletRequest
    ) {

        clientAddressResolver.requireLoopback(servletRequest);

        var result = rotationService.rotate(
                request.refreshToken()
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(tokensFactory.from(result));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @AuthenticationPrincipal AveraPrincipal principal,
            HttpServletRequest servletRequest
    ) {

        clientAddressResolver.requireLoopback(servletRequest);

        logoutService.logout(
                principal.identityId(),
                principal.sessionId()
        );

        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .build();
    }

    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(
            @AuthenticationPrincipal AveraPrincipal principal,
            HttpServletRequest servletRequest
    ) {

        clientAddressResolver.requireLoopback(servletRequest);

        logoutService.logoutAll(
                principal.identityId(),
                principal.sessionId()
        );

        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .build();
    }
}