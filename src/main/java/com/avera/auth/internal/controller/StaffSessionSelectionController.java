package com.avera.auth.internal.controller;

import com.avera.auth.internal.dto.SessionSelectionRequest;
import com.avera.auth.internal.dto.SessionSelectionCancelRequest;
import com.avera.auth.internal.dto.StaffLoginResponse;

import com.avera.auth.internal.session.SessionSelectionLoginService;
import com.avera.auth.internal.session.SessionSelectionService;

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
@RequestMapping("/api/v1/auth/staff/session")
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
@ConditionalOnProperty(
        prefix = "avera.auth.staff-login",
        name = "http-enabled",
        havingValue = "true"
)
public class StaffSessionSelectionController {

    private final SessionSelectionLoginService loginService;
    private final SessionSelectionService selectionService;
    private final ClientAddressResolver clientAddressResolver;

    @PostMapping(
            value = "/select",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<StaffLoginResponse> select(
            @Valid @RequestBody SessionSelectionRequest request,
            HttpServletRequest servletRequest
    ) {

        clientAddressResolver.requireLoopback(servletRequest);

        var tokens = loginService.select(
                request.sessionManagementToken(),
                request.selectedSessionId()
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(
                        StaffLoginResponse.authenticated(tokens)
                );
    }

    @PostMapping(
            value = "/cancel",
            consumes = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<Void> cancel(
            @Valid @RequestBody SessionSelectionCancelRequest request,
            HttpServletRequest servletRequest
    ) {

        clientAddressResolver.requireLoopback(servletRequest);

        selectionService.cancelSelection(
                request.sessionManagementToken()
        );

        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .build();
    }
}