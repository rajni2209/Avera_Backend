package com.avera.auth.internal.jwt;

import com.avera.auth.api.AuthAuthorities;
import com.avera.auth.api.AuthorizationQuery;
import com.avera.auth.api.AveraPrincipal;
import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AveraJwtAuthenticationConverterTest {

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();

    private static final UUID TOKEN_ID =
            UUID.randomUUID();

    @Mock
    private AuthIdentityRepository identityRepository;

    @Mock
    private PasswordCredentialRepository credentialRepository;

    @Mock
    private AuthorizationQuery authorizationQuery;

    private AveraJwtAuthenticationConverter converter;


    @BeforeEach
    void setUp() {

        converter = new AveraJwtAuthenticationConverter(

                identityRepository,

                credentialRepository,

                authorizationQuery
        );
    }


    private Jwt jwt(String subject, String identityType) {

        Instant now = Instant.now();

        return Jwt.withTokenValue("test-jwt-token-value")

                .header("alg", "RS256")

                .header("typ", "JWT")

                .claim("sub", subject)

                .claim("jti", TOKEN_ID.toString())

                .claim("iss", "urn:avera:auth:test")

                .claim("aud", java.util.List.of("avera-api"))

                .claim(
                        JwtClaimNames.IDENTITY_TYPE,
                        identityType
                )

                .claim(
                        JwtClaimNames.TOKEN_USE,
                        "access"
                )

                .issuedAt(now)

                .expiresAt(now.plusSeconds(600))

                .claim("nbf", now)

                .build();
    }


    private Jwt customerJwt() {

        return jwt(
                IDENTITY_ID.toString(),
                "CUSTOMER"
        );
    }


    private Jwt staffJwt() {

        return jwt(
                IDENTITY_ID.toString(),
                "STAFF"
        );
    }


    private void mockIdentity(
            IdentityType type,
            IdentityStatus status
    ) {

        AuthIdentity identity =
                mock(AuthIdentity.class);

        when(identity.getIdentityType())
                .thenReturn(type);

        when(identity.getStatus())
                .thenReturn(status);

        when(identityRepository.findById(IDENTITY_ID))
                .thenReturn(Optional.of(identity));
    }


    private void mockStaffCredential(
            boolean mustChangePassword
    ) {

        PasswordCredential credential =
                mock(PasswordCredential.class);

        when(credential.isMustChangePassword())
                .thenReturn(mustChangePassword);

        when(credentialRepository.findById(IDENTITY_ID))
                .thenReturn(Optional.of(credential));
    }


    private Set<String> authorityNames(
            AbstractAuthenticationToken authentication
    ) {

        return authentication.getAuthorities()

                .stream()

                .map(GrantedAuthority::getAuthority)

                .collect(Collectors.toSet());
    }


    // 1. Authenticate active customer.

    @Test
    void authenticatesActiveCustomer() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        when(authorizationQuery.findBasePermissions(IDENTITY_ID))

                .thenReturn(Set.of(

                        "CUSTOMER_PROFILE_READ_SELF",

                        "CUSTOMER_PROFILE_UPDATE_SELF"
                ));


        AbstractAuthenticationToken authentication =
                converter.convert(customerJwt());


        assertTrue(authentication.isAuthenticated());

        AveraPrincipal principal = assertInstanceOf(

                AveraPrincipal.class,

                authentication.getPrincipal()
        );


        assertEquals(IDENTITY_ID, principal.identityId());

        assertEquals(TOKEN_ID, principal.tokenId());

        assertTrue(principal.isCustomer());

        assertFalse(principal.isStaff());

        assertEquals(
                IDENTITY_ID.toString(),
                authentication.getName()
        );

        assertEquals(

                Set.of(

                        AuthAuthorities.CUSTOMER,

                        "PERMISSION_CUSTOMER_PROFILE_READ_SELF",

                        "PERMISSION_CUSTOMER_PROFILE_UPDATE_SELF",

                        FactorGrantedAuthority.BEARER_AUTHORITY
                ),

                authorityNames(authentication)
        );


        assertNull(authentication.getCredentials());

        assertFalse(
                authentication.toString()
                        .contains("test-jwt-token-value")
        );

        verifyNoInteractions(credentialRepository);
    }


    // 2. Authenticate active staff.

    @Test
    void authenticatesActiveStaff() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        when(authorizationQuery.findBasePermissions(IDENTITY_ID))

                .thenReturn(Set.of(
                        "STAFF_CREATE",
                        "STAFF_RESET_PASSWORD"
                ));


        AbstractAuthenticationToken authentication =
                converter.convert(staffJwt());


        AveraPrincipal principal = assertInstanceOf(

                AveraPrincipal.class,

                authentication.getPrincipal()
        );


        assertTrue(authentication.isAuthenticated());

        assertTrue(principal.isStaff());

        assertFalse(principal.isCustomer());

        assertEquals(

                Set.of(

                        AuthAuthorities.STAFF,

                        "PERMISSION_STAFF_CREATE",

                        "PERMISSION_STAFF_RESET_PASSWORD",

                        FactorGrantedAuthority.BEARER_AUTHORITY
                ),

                authorityNames(authentication)
        );
    }


    // 3. Reject nonexistent identity.

    @Test
    void rejectsNonexistentIdentity() {

        when(identityRepository.findById(IDENTITY_ID))

                .thenReturn(Optional.empty());


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(customerJwt())
        );


        verifyNoInteractions(
                credentialRepository,
                authorizationQuery
        );
    }


    // 4. Reject disabled identity.

    @Test
    void rejectsDisabledIdentity() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.DISABLED
        );


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(customerJwt())
        );


        verifyNoInteractions(
                credentialRepository,
                authorizationQuery
        );
    }


    // 5. Reject pending activation staff.

    @Test
    void rejectsPendingActivationStaff() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.PENDING_ACTIVATION
        );


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(staffJwt())
        );


        verifyNoInteractions(
                credentialRepository,
                authorizationQuery
        );
    }


    // 6. Reject mismatched identity type.

    @Test
    void rejectsIdentityTypeMismatch() {

        AuthIdentity identity =
                mock(AuthIdentity.class);

        when(identity.getIdentityType())
                .thenReturn(IdentityType.STAFF);

        when(identityRepository.findById(IDENTITY_ID))
                .thenReturn(Optional.of(identity));


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(customerJwt())
        );


        verifyNoInteractions(
                credentialRepository,
                authorizationQuery
        );
    }


    // 7. Reject staff with missing credentials.

    @Test
    void rejectsStaffWithMissingCredentials() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        when(credentialRepository.findById(IDENTITY_ID))

                .thenReturn(Optional.empty());


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(staffJwt())
        );


        verifyNoInteractions(authorizationQuery);
    }


    // 8. Reject mandatory password-change accounts.

    @Test
    void rejectsStaffRequiringPasswordChange() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(true);


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(staffJwt())
        );


        verifyNoInteractions(authorizationQuery);
    }


    // 9. Do not grant implicit business permissions.

    @Test
    void authenticatesStaffWithoutBusinessPermissions() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        when(authorizationQuery.findBasePermissions(IDENTITY_ID))

                .thenReturn(Set.of());


        AbstractAuthenticationToken authentication =
                converter.convert(staffJwt());


        assertTrue(authentication.isAuthenticated());

        assertEquals(

                Set.of(

                        AuthAuthorities.STAFF,

                        FactorGrantedAuthority.BEARER_AUTHORITY
                ),

                authorityNames(authentication)
        );
    }


    // 10. Retrieve permissions on every authentication.

    @Test
    void retrievesCurrentPermissionsOnEveryRequest() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        when(authorizationQuery.findBasePermissions(IDENTITY_ID))

                .thenReturn(Set.of("STAFF_CREATE"))

                .thenReturn(Set.of());


        Jwt jwt = staffJwt();

        AbstractAuthenticationToken first =
                converter.convert(jwt);

        AbstractAuthenticationToken second =
                converter.convert(jwt);


        assertTrue(

                authorityNames(first)
                        .contains("PERMISSION_STAFF_CREATE")
        );

        assertFalse(

                authorityNames(second)
                        .contains("PERMISSION_STAFF_CREATE")
        );


        verify(authorizationQuery, times(2))

                .findBasePermissions(IDENTITY_ID);
    }


    // 11. Reject malformed identity UUID.

    @Test
    void rejectsMalformedIdentityId() {

        Jwt jwt = jwt(
                "invalid-identity",
                "CUSTOMER"
        );


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(jwt)
        );


        verifyNoInteractions(

                identityRepository,

                credentialRepository,

                authorizationQuery
        );
    }


    // 12. Reject unsupported identity type.

    @Test
    void rejectsUnsupportedIdentityType() {

        Jwt jwt = jwt(

                IDENTITY_ID.toString(),

                "SUPER_ADMIN"
        );


        assertThrows(

                InvalidBearerTokenException.class,

                () -> converter.convert(jwt)
        );


        verifyNoInteractions(

                identityRepository,

                credentialRepository,

                authorizationQuery
        );
    }
}