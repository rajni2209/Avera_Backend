package com.avera.auth.internal.session;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.SessionTokens;
import com.avera.auth.internal.jwt.JwtTokenService;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class SessionTokensFactory {

    private final JwtTokenService jwtTokenService;

    public SessionTokens from(CreatedSession session) {

        AccessToken access = jwtTokenService.issueForSession(
                session.identityId(),
                session.identityType(),
                session.sessionId(),
                session.idleExpiresAt(),
                session.absoluteExpiresAt()
        );

        return new SessionTokens(
                session.sessionId(),
                access.tokenValue(),
                session.refreshToken(),
                "Bearer",
                access.expiresInSeconds(),
                session.idleExpiresAt(),
                session.absoluteExpiresAt()
        );
    }

    public SessionTokens from(RefreshSessionResult session) {

        AccessToken access = jwtTokenService.issueForSession(
                session.identityId(),
                session.identityType(),
                session.sessionId(),
                session.idleExpiresAt(),
                session.absoluteExpiresAt()
        );

        return new SessionTokens(
                session.sessionId(),
                access.tokenValue(),
                session.refreshToken(),
                "Bearer",
                access.expiresInSeconds(),
                session.idleExpiresAt(),
                session.absoluteExpiresAt()
        );
    }
}