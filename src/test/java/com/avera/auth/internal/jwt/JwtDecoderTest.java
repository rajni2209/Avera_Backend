package com.avera.auth.internal.jwt;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtDecoderTest {

    private static final Instant NOW =
            Instant.parse("2027-01-01T10:00:00Z");

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();

    private static final UUID SESSION_ID =
            UUID.randomUUID();

    private static final String ISSUER =
            "urn:avera:auth:test";

    private static final String AUDIENCE =
            "avera-api";

    private static KeyPair keyPair;

    private static JwtEncoder encoder;

    private static JwtDecoder decoder;


    @BeforeAll
    static void initialize() {

        JwtKeyConfig config = new JwtKeyConfig();

        keyPair = config.jwtSigningKeyPair();

        encoder = config.jwtEncoder(keyPair);


        JwtProperties properties = new JwtProperties(
                ISSUER,
                AUDIENCE,
                600
        );


        Clock clock = Clock.fixed(
                NOW,
                ZoneOffset.UTC
        );


        decoder = config.jwtDecoder(
                keyPair,
                properties,
                clock
        );
    }


    private JwtClaimsSet.Builder validClaims() {

        return JwtClaimsSet.builder()

                .issuer(ISSUER)

                .subject(IDENTITY_ID.toString())

                .audience(List.of(AUDIENCE))

                .issuedAt(NOW)

                .notBefore(NOW)

                .expiresAt(NOW.plusSeconds(600))

                .id(UUID.randomUUID().toString())

                .claim(
                        JwtClaimNames.SESSION_ID,
                        SESSION_ID.toString()
                )

                .claim(
                        JwtClaimNames.IDENTITY_TYPE,
                        "CUSTOMER"
                )

                .claim(
                        JwtClaimNames.TOKEN_USE,
                        "access"
                );
    }


    private String sign(JwtClaimsSet claims) {

        JwsHeader header = JwsHeader

                .with(SignatureAlgorithm.RS256)

                .type("JWT")

                .build();


        return encoder.encode(

                JwtEncoderParameters.from(
                        header,
                        claims
                )

        ).getTokenValue();
    }


    private void assertRejected(String token) {

        assertThrows(
                JwtException.class,
                () -> decoder.decode(token)
        );
    }


    // 1-2. Accept valid customer and staff tokens.

    @ParameterizedTest
    @ValueSource(strings = {"CUSTOMER", "STAFF"})
    void acceptsValidAccessTokens(String identityType) {

        String token = sign(

                validClaims()

                        .claim(
                                JwtClaimNames.IDENTITY_TYPE,
                                identityType
                        )

                        .build()
        );


        Jwt decoded = decoder.decode(token);


        assertEquals(
                IDENTITY_ID.toString(),
                decoded.getSubject()
        );

        assertEquals(
                identityType,
                decoded.getClaimAsString(
                        JwtClaimNames.IDENTITY_TYPE
                )
        );

        assertEquals(
                NOW.plusSeconds(600),
                decoded.getExpiresAt()
        );
        assertEquals(

                SESSION_ID.toString(),

                decoded.getClaimAsString(
                        JwtClaimNames.SESSION_ID
                )
        );
    }


    // 3-11. Reject missing mandatory claims.

    @ParameterizedTest
    @ValueSource(strings = {
            "iss",
            "sub",
            "aud",
            "iat",
            "nbf",
            "exp",
            "jti",
            "identity_type",
            "token_use"
    })
    void rejectsMissingMandatoryClaims(String claimName) {

        String token = sign(

                validClaims()

                        .claims(claims ->
                                claims.remove(claimName)
                        )

                        .build()
        );

        assertRejected(token);
    }


    // 12-16. Reject invalid claim values.

    @ParameterizedTest
    @CsvSource({
            "iss, urn:avera:auth:dev",
            "sub, invalid-identity",
            "jti, invalid-token-id",
            "identity_type, SUPER_ADMIN",
            "token_use, refresh"
    })
    void rejectsInvalidClaimValues(
            String claimName,
            String value
    ) {

        String token = sign(

                validClaims()

                        .claim(claimName, value)

                        .build()
        );

        assertRejected(token);
    }


    // 17. Reject incorrect audience.

    @Test
    void rejectsIncorrectAudience() {

        String token = sign(

                validClaims()

                        .audience(List.of("another-api"))

                        .build()
        );

        assertRejected(token);
    }


    // 18. Reject additional unintended audiences.

    @Test
    void rejectsMultipleAudiences() {

        String token = sign(

                validClaims()

                        .audience(
                                List.of(
                                        AUDIENCE,
                                        "another-api"
                                )
                        )

                        .build()
        );

        assertRejected(token);
    }


    // 19. Reject expired token.

    @Test
    void rejectsExpiredToken() {

        Instant issuedAt = NOW.minusSeconds(600);

        String token = sign(

                validClaims()

                        .issuedAt(issuedAt)

                        .notBefore(issuedAt)

                        .expiresAt(NOW)

                        .build()
        );

        assertRejected(token);
    }


    // 20. Reject token that cannot be used yet.

    @Test
    void rejectsFutureNotBeforeTime() {

        String token = sign(

                validClaims()

                        .notBefore(NOW.plusSeconds(30))

                        .build()
        );

        assertRejected(token);
    }


    // 21. Reject future issuance time.

    @Test
    void rejectsFutureIssuedAtTime() {

        Instant future = NOW.plusSeconds(30);

        String token = sign(

                validClaims()

                        .issuedAt(future)

                        .notBefore(future)

                        .expiresAt(future.plusSeconds(600))

                        .build()
        );

        assertRejected(token);
    }


    // 22. Reject excessive token lifetime.

    @Test
    void rejectsExcessiveTokenLifetime() {

        String token = sign(

                validClaims()

                        .expiresAt(NOW.plusSeconds(601))

                        .build()
        );

        assertRejected(token);
    }


    // 23. Reject modified signature.

    @Test
    void rejectsTamperedSignature() {

        String token = sign(
                validClaims().build()
        );

        String[] parts = token.split("\\.");

        char replacement =
                parts[2].charAt(0) == 'A' ? 'B' : 'A';

        String modifiedSignature =
                replacement + parts[2].substring(1);

        String tamperedToken =

                parts[0] + "."

                        + parts[1] + "."

                        + modifiedSignature;


        assertRejected(tamperedToken);
    }


    // 24. Reject token signed with another RSA key.

    @Test
    void rejectsTokenSignedByDifferentKey() {

        JwtKeyConfig config = new JwtKeyConfig();

        KeyPair anotherKeyPair =
                config.jwtSigningKeyPair();

        JwtEncoder anotherEncoder =
                config.jwtEncoder(anotherKeyPair);


        JwsHeader header = JwsHeader

                .with(SignatureAlgorithm.RS256)

                .type("JWT")

                .build();


        String token = anotherEncoder.encode(

                JwtEncoderParameters.from(
                        header,
                        validClaims().build()
                )

        ).getTokenValue();


        assertRejected(token);
    }


    // 25. Reject another signing algorithm.

    @Test
    void rejectsUnsupportedSigningAlgorithm() {

        JwtEncoder alternativeEncoder =
                NimbusJwtEncoder.withKeyPair(

                                (RSAPublicKey) keyPair.getPublic(),

                                (RSAPrivateKey) keyPair.getPrivate()
                        )

                        .algorithm(SignatureAlgorithm.RS512)

                        .build();


        JwsHeader header = JwsHeader

                .with(SignatureAlgorithm.RS512)

                .type("JWT")

                .build();


        String token = alternativeEncoder.encode(

                JwtEncoderParameters.from(
                        header,
                        validClaims().build()
                )

        ).getTokenValue();


        assertRejected(token);
    }


    // 26. Reject malformed JWT.

    @Test
    void rejectsMalformedToken() {

        assertRejected("invalid.jwt.token");
    }


    // 27. Reject JWT without required header type.

    @Test
    void rejectsMissingTokenHeaderType() {

        JwsHeader header = JwsHeader

                .with(SignatureAlgorithm.RS256)

                .build();


        String token = encoder.encode(

                JwtEncoderParameters.from(
                        header,
                        validClaims().build()
                )

        ).getTokenValue();


        assertRejected(token);
    }
}