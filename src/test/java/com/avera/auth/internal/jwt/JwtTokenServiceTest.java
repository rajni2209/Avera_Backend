package com.avera.auth.internal.jwt;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.common.api.AveraException;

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


    @BeforeAll
    static void initializeSigningKeys() {

        JwtKeyConfig config = new JwtKeyConfig();

        KeyPair keyPair =
                config.jwtSigningKeyPair();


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


    @Test
    void generatesValidCustomerAccessToken() {

        UUID identityId = UUID.randomUUID();


        CustomerAuthenticationResult authentication =
                new CustomerAuthenticationResult(

                        identityId,

                        true,

                        now
                );


        AccessToken token =
                tokenService.issueForCustomer(authentication);


        assertNotNull(token.tokenValue());

        assertEquals(3, token.tokenValue().split("\\.").length);


        Jwt decoded = decoder.decode(token.tokenValue());


        assertEquals(
                identityId.toString(),
                decoded.getSubject()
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

        assertEquals(1, decoded.getAudience().size());

        assertTrue(
                decoded.getAudience().contains("avera-api")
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


    @Test
    void generatesValidStaffAccessToken() {

        UUID identityId = UUID.randomUUID();


        StaffAuthenticationResult authentication =
                new StaffAuthenticationResult(

                        identityId,

                        StaffAuthenticationStatus.PASSWORD_VERIFIED,

                        now
                );


        AccessToken token =
                tokenService.issueForStaff(authentication);


        Jwt decoded = decoder.decode(token.tokenValue());


        assertEquals(
                identityId.toString(),
                decoded.getSubject()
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


    @Test
    void rejectsStaffRequiringPasswordChange() {

        StaffAuthenticationResult authentication =
                new StaffAuthenticationResult(

                        UUID.randomUUID(),

                        StaffAuthenticationStatus
                                .PASSWORD_CHANGE_REQUIRED,

                        now
                );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> tokenService.issueForStaff(
                        authentication
                )
        );


        assertEquals(

                AveraException.Kind.FORBIDDEN,

                exception.getKind()
        );

        assertEquals(

                "PASSWORD_CHANGE_REQUIRED",

                exception.getCode()
        );
    }


    @Test
    void returnsCorrectExpirationMetadata() {

        CustomerAuthenticationResult authentication =
                new CustomerAuthenticationResult(

                        UUID.randomUUID(),

                        false,

                        now
                );


        AccessToken token =
                tokenService.issueForCustomer(authentication);


        assertEquals(now, token.issuedAt());

        assertEquals(
                now.plusSeconds(600),
                token.expiresAt()
        );

        assertEquals(600L, token.expiresInSeconds());
    }


    @Test
    void generatesUniqueTokenIdsForSameIdentity() {

        CustomerAuthenticationResult authentication =
                new CustomerAuthenticationResult(

                        UUID.randomUUID(),

                        false,

                        now
                );


        AccessToken first =
                tokenService.issueForCustomer(authentication);

        AccessToken second =
                tokenService.issueForCustomer(authentication);


        Jwt firstJwt = decoder.decode(first.tokenValue());

        Jwt secondJwt = decoder.decode(second.tokenValue());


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
    }


    @Test
    void doesNotIncludeSensitiveInformationInClaims() {

        StaffAuthenticationResult authentication =
                new StaffAuthenticationResult(

                        UUID.randomUUID(),

                        StaffAuthenticationStatus.PASSWORD_VERIFIED,

                        now
                );


        AccessToken token =
                tokenService.issueForStaff(authentication);


        Jwt decoded = decoder.decode(token.tokenValue());


        assertFalse(decoded.hasClaim("password"));

        assertFalse(decoded.hasClaim("password_hash"));

        assertFalse(decoded.hasClaim("otp"));

        assertFalse(decoded.hasClaim("email"));

        assertFalse(decoded.hasClaim("mobile_number"));

        assertFalse(decoded.hasClaim("roles"));

        assertFalse(decoded.hasClaim("permissions"));
    }


    @Test
    void redactsAccessTokenFromToString() {

        CustomerAuthenticationResult authentication =
                new CustomerAuthenticationResult(

                        UUID.randomUUID(),

                        false,

                        now
                );


        AccessToken token =
                tokenService.issueForCustomer(authentication);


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


    @Test
    void rejectsNullAuthenticationResults() {

        assertThrows(

                NullPointerException.class,

                () -> tokenService.issueForCustomer(null)
        );


        assertThrows(

                NullPointerException.class,

                () -> tokenService.issueForStaff(null)
        );
    }


    @Test
    void rejectsMissingIdentityId() {

        assertThrows(

                NullPointerException.class,

                () -> tokenService.issueForCustomer(

                        new CustomerAuthenticationResult(

                                null,

                                false,

                                now
                        )
                )
        );
    }

    @Test
    void customerTokenContainsOnlyApprovedClaims() {

        AccessToken token = tokenService.issueForCustomer(

                new CustomerAuthenticationResult(

                        UUID.randomUUID(),

                        false,

                        now
                )
        );

        Jwt decoded = decoder.decode(token.tokenValue());

        Set<String> approvedClaims = Set.of(

                "iss",
                "sub",
                "aud",
                "iat",
                "nbf",
                "exp",
                "jti",
                "identity_type",
                "token_use"
        );

        assertEquals(
                approvedClaims,
                decoded.getClaims().keySet()
        );
    }


    @Test
    void staffTokenContainsOnlyApprovedClaims() {

        AccessToken token = tokenService.issueForStaff(

                new StaffAuthenticationResult(

                        UUID.randomUUID(),

                        StaffAuthenticationStatus.PASSWORD_VERIFIED,

                        now
                )
        );

        Jwt decoded = decoder.decode(token.tokenValue());

        Set<String> approvedClaims = Set.of(

                "iss",
                "sub",
                "aud",
                "iat",
                "nbf",
                "exp",
                "jti",
                "identity_type",
                "token_use"
        );

        assertEquals(
                approvedClaims,
                decoded.getClaims().keySet()
        );
    }


    @Test
    void generatesCanonicalUuidTokenIdentifiers() {

        AccessToken token = tokenService.issueForCustomer(

                new CustomerAuthenticationResult(

                        UUID.randomUUID(),

                        false,

                        now
                )
        );

        Jwt decoded = decoder.decode(token.tokenValue());

        String tokenId = decoded.getId();

        assertNotNull(tokenId);

        assertEquals(
                tokenId,
                UUID.fromString(tokenId).toString()
        );
    }


    @Test
    void customerAndStaffTokensHaveDistinctIdentityTypes() {

        UUID identityId = UUID.randomUUID();

        AccessToken customerToken =
                tokenService.issueForCustomer(

                        new CustomerAuthenticationResult(

                                identityId,

                                false,

                                now
                        )
                );

        AccessToken staffToken =
                tokenService.issueForStaff(

                        new StaffAuthenticationResult(

                                identityId,

                                StaffAuthenticationStatus.PASSWORD_VERIFIED,

                                now
                        )
                );

        Jwt customerJwt =
                decoder.decode(customerToken.tokenValue());

        Jwt staffJwt =
                decoder.decode(staffToken.tokenValue());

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


    @Test
    void tokenMetadataMatchesSignedJwtClaims() {

        AccessToken token = tokenService.issueForStaff(

                new StaffAuthenticationResult(

                        UUID.randomUUID(),

                        StaffAuthenticationStatus.PASSWORD_VERIFIED,

                        now
                )
        );

        Jwt decoded = decoder.decode(token.tokenValue());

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
}