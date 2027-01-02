package com.avera.auth.internal.jwt;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.IdentityType;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

@Service
@Profile("(dev | test) & !prod")
public class JwtTokenService {

    private final JwtEncoder jwtEncoder;
    private final JwtProperties properties;
    private final Clock clock;

    public JwtTokenService(
            JwtEncoder jwtEncoder,
            JwtProperties properties,
            @Qualifier("otpClock") Clock clock
    ) {
        this.jwtEncoder = jwtEncoder;
        this.properties = properties;
        this.clock = clock;
    }

    public AccessToken issueForSession(
            UUID identityId,
            IdentityType identityType,
            UUID sessionId,
            Instant idleExpiresAt,
            Instant absoluteExpiresAt
    ) {
        Objects.requireNonNull(identityId);
        Objects.requireNonNull(identityType);
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(idleExpiresAt);
        Objects.requireNonNull(absoluteExpiresAt);

        Instant issuedAt = clock.instant()
                .truncatedTo(ChronoUnit.SECONDS);

        Instant expiresAt = issuedAt.plusSeconds(
                properties.accessTokenValiditySeconds()
        );

        if (expiresAt.isAfter(idleExpiresAt)) {
            expiresAt = idleExpiresAt;
        }

        if (expiresAt.isAfter(absoluteExpiresAt)) {
            expiresAt = absoluteExpiresAt;
        }

        expiresAt = expiresAt.truncatedTo(
                ChronoUnit.SECONDS
        );

        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalStateException(
                    "Session lifetime is insufficient."
            );
        }

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .subject(identityId.toString())
                .audience(List.of(properties.audience()))
                .issuedAt(issuedAt)
                .notBefore(issuedAt)
                .expiresAt(expiresAt)
                .id(UUID.randomUUID().toString())
                .claim("sid", sessionId.toString())
                .claim(
                        JwtClaimNames.IDENTITY_TYPE,
                        identityType.name()
                )
                .claim(
                        JwtClaimNames.TOKEN_USE,
                        JwtClaimNames.ACCESS_TOKEN
                )
                .build();

        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .type("JWT")
                .build();

        Jwt jwt = jwtEncoder.encode(
                JwtEncoderParameters.from(
                        header,
                        claims
                )
        );

        return new AccessToken(
                jwt.getTokenValue(),
                issuedAt,
                expiresAt,
                expiresAt.getEpochSecond()
                        - issuedAt.getEpochSecond()
        );
    }
}