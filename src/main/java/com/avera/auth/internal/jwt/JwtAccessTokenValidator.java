package com.avera.auth.internal.jwt;

import com.avera.auth.api.IdentityType;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class JwtAccessTokenValidator
        implements OAuth2TokenValidator<Jwt> {

    private final JwtProperties properties;
    private final Clock clock;

    public JwtAccessTokenValidator(
            JwtProperties properties,
            Clock clock
    ) {
        this.properties = properties;
        this.clock = clock;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {

        // 1. Validate token headers.

        if (!"RS256".equals(jwt.getHeaders().get("alg"))
                || !"JWT".equals(jwt.getHeaders().get("typ"))) {

            return invalid();
        }

        // 2. Validate issuer.

        if (!properties.issuer().equals(
                jwt.getClaims().get("iss")
        )) {

            return invalid();
        }

        // 3. Validate audience.

        if (!List.of(properties.audience())
                .equals(jwt.getAudience())) {

            return invalid();
        }

        // 4. Validate identity ID and token ID.

        // 4. Validate identity ID, token ID and session ID.

        Object sessionId = jwt.getClaims()
                .get(JwtClaimNames.SESSION_ID);

        if (!isValidUuid(jwt.getSubject())
                || !isValidUuid(jwt.getId())
                || !(sessionId instanceof String sessionIdValue)
                || !isValidUuid(sessionIdValue)) {

            return invalid();
        }

        // 5. Validate identity type.

        Object identityType = jwt.getClaims()
                .get(JwtClaimNames.IDENTITY_TYPE);

        if (!IdentityType.CUSTOMER.name().equals(identityType)
                && !IdentityType.STAFF.name().equals(identityType)) {

            return invalid();
        }

        // 6. Validate token purpose.

        if (!JwtClaimNames.ACCESS_TOKEN.equals(
                jwt.getClaims().get(JwtClaimNames.TOKEN_USE)
        )) {

            return invalid();
        }

        // 7. Require all timestamp claims.

        Instant issuedAt = jwt.getIssuedAt();
        Instant notBefore = jwt.getNotBefore();
        Instant expiresAt = jwt.getExpiresAt();

        if (issuedAt == null
                || notBefore == null
                || expiresAt == null) {

            return invalid();
        }

        Instant now = clock.instant();

        // 8. Validate timestamp ordering.

        if (notBefore.isBefore(issuedAt)
                || !expiresAt.isAfter(notBefore)) {

            return invalid();
        }

        // 9. Validate current token usability.

        if (issuedAt.isAfter(now)
                || notBefore.isAfter(now)
                || !expiresAt.isAfter(now)) {

            return invalid();
        }

        // 10. Validate maximum token lifetime.

        Duration lifetime = Duration.between(
                issuedAt,
                expiresAt
        );

        Duration maximumLifetime = Duration.ofSeconds(
                properties.accessTokenValiditySeconds()
        );

        if (lifetime.compareTo(maximumLifetime) > 0) {

            return invalid();
        }

        return OAuth2TokenValidatorResult.success();
    }

    private boolean isValidUuid(String value) {

        if (value == null || value.length() != 36) {
            return false;
        }

        try {

            UUID uuid = UUID.fromString(value);

            return uuid.toString().equals(value);

        } catch (IllegalArgumentException exception) {

            return false;
        }
    }

    private OAuth2TokenValidatorResult invalid() {

        return OAuth2TokenValidatorResult.failure(

                new OAuth2Error(
                        "invalid_token",
                        "Invalid access token.",
                        null
                )
        );
    }
}