package com.avera.auth.internal.jwt;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.IdentityType;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class JwtTokenServiceTest {

    private static JwtEncoder encoder;
    private static JwtDecoder decoder;

    private JwtTokenService tokenService;

    private Instant now;

    private UUID identityId;
    private UUID sessionId;

    @BeforeAll
    static void initializeSigningKeys() {

        JwtKeyConfig config = new JwtKeyConfig();

        KeyPair keyPair = config.jwtSigningKeyPair();

        encoder = config.jwtEncoder(keyPair);

        decoder = NimbusJwtDecoder
                .withPublicKey(
                        (RSAPublicKey) keyPair.getPublic()
                )
                .build();
    }

    @BeforeEach
    void setUp() {

        now = Instant.now()
                .truncatedTo(ChronoUnit.SECONDS);

        identityId = UUID.randomUUID();
        sessionId = UUID.randomUUID();

        JwtProperties properties = new JwtProperties(
                "urn:avera:auth:test",
                "avera-api",
                600
        );

        Clock clock = Clock.fixed(
                now,
                ZoneOffset.UTC
        );

        tokenService = new JwtTokenService(
                encoder,
                properties,
                clock
        );
    }

    private AccessToken issueToken(IdentityType type) {

        return tokenService.issueForSession(
                identityId,
                type,
                sessionId,
                now.plusSeconds(3600),
                now.plusSeconds(86400)
        );
    }

    private Set<String> approvedClaims() {

        return Set.of(
                "iss",
                "sub",
                "aud",
                "iat",
                "nbf",
                "exp",
                "jti",
                "sid",
                "identity_type",
                "token_use"
        );
    }

    // 1. Customer access token.

    @Test
    void generatesValidCustomerAccessToken() {

        AccessToken token = issueToken(
                IdentityType.CUSTOMER
        );

        assertNotNull(token.tokenValue());

        assertEquals(
                3,
                token.tokenValue().split("\\.").length
        );

        Jwt decoded = decoder.decode(
                token.tokenValue()
        );

        assertEquals(
                identityId.toString(),
                decoded.getSubject()
        );

        assertEquals(
                sessionId.toString(),
                decoded.getClaimAsString("sid")
        );

        assertEquals(
                "CUSTOMER",
                decoded.getClaimAsString(
                        JwtClaimNames.IDENTITY_TYPE
                )
        );

        assertEquals(
                "access",
                decoded.getClaimAsString(
                        JwtClaimNames.TOKEN_USE
                )
        );

        assertEquals(
                "urn:avera:auth:test",
                decoded.getClaimAsString("iss")
        );

        assertEquals(
                List.of("avera-api"),
                decoded.getAudience()
        );

        assertEquals(now, decoded.getIssuedAt());

        assertEquals(now, decoded.getNotBefore());

        assertEquals(
                now.plusSeconds(600),
                decoded.getExpiresAt()
        );

        assertNotNull(decoded.getId());

        assertEquals(
                "RS256",
                decoded.getHeaders().get("alg")
        );

        assertEquals(
                "JWT",
                decoded.getHeaders().get("typ")
        );
    }

    // 2. Staff access token.

    @Test
    void generatesValidStaffAccessToken() {

        AccessToken token = issueToken(
                IdentityType.STAFF
        );

        Jwt decoded = decoder.decode(
                token.tokenValue()
        );

        assertEquals(
                identityId.toString(),
                decoded.getSubject()
        );

        assertEquals(
                sessionId.toString(),
                decoded.getClaimAsString("sid")
        );

        assertEquals(
                "STAFF",
                decoded.getClaimAsString(
                        JwtClaimNames.IDENTITY_TYPE
                )
        );

        assertEquals(
                "access",
                decoded.getClaimAsString(
                        JwtClaimNames.TOKEN_USE
                )
        );
    }

    // 3. Expiration metadata.

    @Test
    void returnsCorrectExpirationMetadata() {

        AccessToken token = issueToken(
                IdentityType.CUSTOMER
        );

        assertEquals(now, token.issuedAt());

        assertEquals(
                now.plusSeconds(600),
                token.expiresAt()
        );

        assertEquals(
                600L,
                token.expiresInSeconds()
        );
    }

    // 4. Unique token IDs.

    @Test
    void generatesUniqueTokenIdsForSameSession() {

        AccessToken first = issueToken(
                IdentityType.CUSTOMER
        );

        AccessToken second = issueToken(
                IdentityType.CUSTOMER
        );

        Jwt firstJwt = decoder.decode(
                first.tokenValue()
        );

        Jwt secondJwt = decoder.decode(
                second.tokenValue()
        );

        assertNotEquals(
                firstJwt.getId(),
                secondJwt.getId()
        );

        assertNotEquals(
                first.tokenValue(),
                second.tokenValue()
        );

        assertEquals(
                firstJwt.getSubject(),
                secondJwt.getSubject()
        );

        assertEquals(
                firstJwt.getClaimAsString("sid"),
                secondJwt.getClaimAsString("sid")
        );
    }

    // 5. Sensitive information must not be exposed.

    @Test
    void doesNotIncludeSensitiveInformationInClaims() {

        Jwt decoded = decoder.decode(
                issueToken(IdentityType.STAFF)
                        .tokenValue()
        );

        assertFalse(decoded.hasClaim("password"));
        assertFalse(decoded.hasClaim("password_hash"));
        assertFalse(decoded.hasClaim("otp"));
        assertFalse(decoded.hasClaim("email"));
        assertFalse(decoded.hasClaim("mobile_number"));
        assertFalse(decoded.hasClaim("roles"));
        assertFalse(decoded.hasClaim("permissions"));
        assertFalse(decoded.hasClaim("refresh_token"));
        assertFalse(decoded.hasClaim("refreshToken"));
        assertFalse(decoded.hasClaim("credential_version"));
        assertFalse(decoded.hasClaim("device_name"));
    }

    // 6. Token redaction.

    @Test
    void redactsAccessTokenFromToString() {

        AccessToken token = issueToken(
                IdentityType.CUSTOMER
        );

        assertFalse(
                token.toString().contains(
                        token.tokenValue()
                )
        );

        assertTrue(
                token.toString().contains(
                        "tokenValue=REDACTED"
                )
        );
    }

    // 7. Missing identity ID.

    @Test
    void rejectsMissingIdentityId() {

        assertThrows(
                NullPointerException.class,
                () -> tokenService.issueForSession(
                        null,
                        IdentityType.CUSTOMER,
                        sessionId,
                        now.plusSeconds(3600),
                        now.plusSeconds(86400)
                )
        );
    }

    // 8. Missing identity type.

    @Test
    void rejectsMissingIdentityType() {

        assertThrows(
                NullPointerException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        null,
                        sessionId,
                        now.plusSeconds(3600),
                        now.plusSeconds(86400)
                )
        );
    }

    // 9. Missing session ID.

    @Test
    void rejectsMissingSessionId() {

        assertThrows(
                NullPointerException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        null,
                        now.plusSeconds(3600),
                        now.plusSeconds(86400)
                )
        );
    }

    // 10. Missing idle expiration.

    @Test
    void rejectsMissingIdleExpiration() {

        assertThrows(
                NullPointerException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        sessionId,
                        null,
                        now.plusSeconds(86400)
                )
        );
    }

    // 11. Missing absolute expiration.

    @Test
    void rejectsMissingAbsoluteExpiration() {

        assertThrows(
                NullPointerException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        sessionId,
                        now.plusSeconds(3600),
                        null
                )
        );
    }

    // 12. Customer claim allowlist.

    @Test
    void customerTokenContainsOnlyApprovedClaims() {

        Jwt decoded = decoder.decode(
                issueToken(IdentityType.CUSTOMER)
                        .tokenValue()
        );

        assertEquals(
                approvedClaims(),
                decoded.getClaims().keySet()
        );
    }

    // 13. Staff claim allowlist.

    @Test
    void staffTokenContainsOnlyApprovedClaims() {

        Jwt decoded = decoder.decode(
                issueToken(IdentityType.STAFF)
                        .tokenValue()
        );

        assertEquals(
                approvedClaims(),
                decoded.getClaims().keySet()
        );
    }

    // 14. Canonical token ID.

    @Test
    void generatesCanonicalUuidTokenIdentifiers() {

        Jwt decoded = decoder.decode(
                issueToken(IdentityType.CUSTOMER)
                        .tokenValue()
        );

        String tokenId = decoded.getId();

        assertNotNull(tokenId);

        assertEquals(
                tokenId,
                UUID.fromString(tokenId).toString()
        );
    }

    // 15. Canonical session ID.

    @Test
    void generatesCanonicalSessionIdentifierClaim() {

        Jwt decoded = decoder.decode(
                issueToken(IdentityType.CUSTOMER)
                        .tokenValue()
        );

        String sid = decoded.getClaimAsString("sid");

        assertEquals(sessionId.toString(), sid);

        assertEquals(
                sid,
                UUID.fromString(sid).toString()
        );
    }

    // 16. Distinct identity types.

    @Test
    void customerAndStaffTokensHaveDistinctIdentityTypes() {

        AccessToken customerToken = issueToken(
                IdentityType.CUSTOMER
        );

        AccessToken staffToken = issueToken(
                IdentityType.STAFF
        );

        Jwt customerJwt = decoder.decode(
                customerToken.tokenValue()
        );

        Jwt staffJwt = decoder.decode(
                staffToken.tokenValue()
        );

        assertEquals(
                "CUSTOMER",
                customerJwt.getClaimAsString("identity_type")
        );

        assertEquals(
                "STAFF",
                staffJwt.getClaimAsString("identity_type")
        );

        assertNotEquals(
                customerJwt.getId(),
                staffJwt.getId()
        );

        assertNotEquals(
                customerToken.tokenValue(),
                staffToken.tokenValue()
        );
    }

    // 17. Metadata matches signed claims.

    @Test
    void tokenMetadataMatchesSignedJwtClaims() {

        AccessToken token = issueToken(
                IdentityType.STAFF
        );

        Jwt decoded = decoder.decode(
                token.tokenValue()
        );

        assertEquals(
                token.issuedAt(),
                decoded.getIssuedAt()
        );

        assertEquals(
                token.expiresAt(),
                decoded.getExpiresAt()
        );

        assertEquals(
                token.issuedAt().plusSeconds(
                        token.expiresInSeconds()
                ),
                token.expiresAt()
        );

        assertEquals(
                token.issuedAt(),
                decoded.getNotBefore()
        );

        assertEquals(
                List.of("avera-api"),
                decoded.getAudience()
        );

        assertEquals(
                "urn:avera:auth:test",
                decoded.getClaimAsString("iss")
        );
    }

    // 18. Cap access token at idle expiration.

    @Test
    void capsAccessTokenAtSessionIdleExpiration() {

        AccessToken token = tokenService.issueForSession(
                identityId,
                IdentityType.CUSTOMER,
                sessionId,
                now.plusSeconds(120),
                now.plusSeconds(3600)
        );

        assertEquals(
                now.plusSeconds(120),
                token.expiresAt()
        );

        assertEquals(
                120L,
                token.expiresInSeconds()
        );

        Jwt decoded = decoder.decode(
                token.tokenValue()
        );

        assertEquals(
                token.expiresAt(),
                decoded.getExpiresAt()
        );
    }

    // 19. Cap access token at absolute expiration.

    @Test
    void capsAccessTokenAtSessionAbsoluteExpiration() {

        AccessToken token = tokenService.issueForSession(
                identityId,
                IdentityType.STAFF,
                sessionId,
                now.plusSeconds(3600),
                now.plusSeconds(180)
        );

        assertEquals(
                now.plusSeconds(180),
                token.expiresAt()
        );

        assertEquals(
                180L,
                token.expiresInSeconds()
        );
    }

    // 20. Configured JWT validity remains the upper limit.

    @Test
    void neverExceedsConfiguredAccessTokenValidity() {

        AccessToken token = issueToken(
                IdentityType.STAFF
        );

        assertEquals(
                now.plusSeconds(600),
                token.expiresAt()
        );

        assertEquals(
                600L,
                token.expiresInSeconds()
        );
    }

    // 21. Expired idle deadline.

    @Test
    void rejectsExpiredIdleDeadline() {

        assertThrows(
                IllegalStateException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        sessionId,
                        now.minusSeconds(1),
                        now.plusSeconds(3600)
                )
        );
    }

    // 22. Idle expiration boundary.

    @Test
    void rejectsIdleDeadlineEqualToIssuanceTime() {

        assertThrows(
                IllegalStateException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        sessionId,
                        now,
                        now.plusSeconds(3600)
                )
        );
    }

    // 23. Expired absolute deadline.

    @Test
    void rejectsExpiredAbsoluteDeadline() {

        assertThrows(
                IllegalStateException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.STAFF,
                        sessionId,
                        now.plusSeconds(3600),
                        now.minusSeconds(1)
                )
        );
    }

    // 24. Absolute expiration boundary.

    @Test
    void rejectsAbsoluteDeadlineEqualToIssuanceTime() {

        assertThrows(
                IllegalStateException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.STAFF,
                        sessionId,
                        now.plusSeconds(3600),
                        now
                )
        );
    }

    // 25. Do not round expiration beyond session deadline.

    @Test
    void truncatesExpirationToWholeSeconds() {

        AccessToken token = tokenService.issueForSession(
                identityId,
                IdentityType.CUSTOMER,
                sessionId,
                now.plusSeconds(120).plusMillis(750),
                now.plusSeconds(3600)
        );

        assertEquals(
                now.plusSeconds(120),
                token.expiresAt()
        );

        assertEquals(
                120L,
                token.expiresInSeconds()
        );
    }

    // 26. Reject subsecond remaining validity.

    @Test
    void rejectsSessionWithLessThanOneSecondRemaining() {

        assertThrows(
                IllegalStateException.class,
                () -> tokenService.issueForSession(
                        identityId,
                        IdentityType.CUSTOMER,
                        sessionId,
                        now.plusMillis(500),
                        now.plusSeconds(3600)
                )
        );
    }

    // 27. Different sessions have different sid claims.

    @Test
    void distinguishesSessionsForSameIdentity() {

        UUID secondSessionId = UUID.randomUUID();

        AccessToken first = issueToken(
                IdentityType.STAFF
        );

        AccessToken second = tokenService.issueForSession(
                identityId,
                IdentityType.STAFF,
                secondSessionId,
                now.plusSeconds(3600),
                now.plusSeconds(86400)
        );

        Jwt firstJwt = decoder.decode(
                first.tokenValue()
        );

        Jwt secondJwt = decoder.decode(
                second.tokenValue()
        );

        assertEquals(
                firstJwt.getSubject(),
                secondJwt.getSubject()
        );

        assertEquals(
                sessionId.toString(),
                firstJwt.getClaimAsString("sid")
        );

        assertEquals(
                secondSessionId.toString(),
                secondJwt.getClaimAsString("sid")
        );

        assertNotEquals(
                firstJwt.getClaimAsString("sid"),
                secondJwt.getClaimAsString("sid")
        );
    }
}