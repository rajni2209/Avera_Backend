package com.avera.auth.internal.jwt;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtSessionIdValidatorTest {

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    private static final String SESSION_ID =
            "abcdef12-1234-4567-89ab-abcdef123456";

    private final JwtAccessTokenValidator validator =
            new JwtAccessTokenValidator(
                    new JwtProperties(
                            "urn:avera:auth:test",
                            "avera-api",
                            900
                    ),
                    Clock.fixed(NOW, ZoneOffset.UTC)
            );

    private Jwt.Builder validJwtBuilder() {

        return Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .header("typ", "JWT")
                .claim("iss", "urn:avera:auth:test")
                .claim("aud", List.of("avera-api"))
                .claim("sub", UUID.randomUUID().toString())
                .claim("jti", UUID.randomUUID().toString())
                .claim("identity_type", "CUSTOMER")
                .claim("token_use", "access")
                .issuedAt(NOW)
                .claim("nbf", NOW)
                .expiresAt(NOW.plusSeconds(900));
    }

    private Jwt jwtWithSessionId(Object sessionId) {

        return validJwtBuilder()
                .claim(JwtClaimNames.SESSION_ID, sessionId)
                .build();
    }

    @Test
    void acceptsCanonicalSessionId() {

        assertFalse(
                validator.validate(
                        jwtWithSessionId(SESSION_ID)
                ).hasErrors()
        );
    }

    @Test
    void rejectsMissingSessionId() {

        assertTrue(
                validator.validate(
                        validJwtBuilder().build()
                ).hasErrors()
        );
    }

    @Test
    void rejectsEmptySessionId() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId("")
                ).hasErrors()
        );
    }

    @Test
    void rejectsBlankSessionId() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId("   ")
                ).hasErrors()
        );
    }

    @Test
    void rejectsMalformedSessionId() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId("invalid-session-id")
                ).hasErrors()
        );
    }

    @Test
    void rejectsNumericSessionId() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId(12345)
                ).hasErrors()
        );
    }

    @Test
    void rejectsArraySessionId() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId(List.of(SESSION_ID))
                ).hasErrors()
        );
    }

    @Test
    void rejectsUppercaseSessionId() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId(
                                SESSION_ID.toUpperCase(Locale.ROOT)
                        )
                ).hasErrors()
        );
    }

    @Test
    void rejectsSessionIdWithWhitespace() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId(" " + SESSION_ID)
                ).hasErrors()
        );
    }

    @Test
    void rejectsAbbreviatedUuid() {

        assertTrue(
                validator.validate(
                        jwtWithSessionId("1-1-1-1-1")
                ).hasErrors()
        );
    }

    @Test
    void acceptsStaffTokenWithValidSessionId() {

        Jwt jwt = validJwtBuilder()
                .claim("identity_type", "STAFF")
                .claim(JwtClaimNames.SESSION_ID, SESSION_ID)
                .build();

        assertFalse(
                validator.validate(jwt).hasErrors()
        );
    }
}