package com.avera.auth.internal.jwt;

import com.avera.auth.api.AuthAuthorities;
import com.avera.auth.api.AuthorizationQuery;
import com.avera.auth.api.AveraPrincipal;
import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.SessionRevocationReason;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;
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

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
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

    private static final UUID SESSION_ID =
            UUID.randomUUID();

    private static final Instant NOW =
            Instant.parse("2027-01-02T10:00:00Z");

    @Mock
    private AuthIdentityRepository identityRepository;

    @Mock
    private PasswordCredentialRepository credentialRepository;

    @Mock
    private AuthSessionRepository sessionRepository;

    @Mock
    private AuthorizationQuery authorizationQuery;

    private AveraJwtAuthenticationConverter converter;

    @BeforeEach
    void setUp() {

        Clock clock = Clock.fixed(
                NOW,
                ZoneOffset.UTC
        );

        converter = new AveraJwtAuthenticationConverter(
                identityRepository,
                credentialRepository,
                sessionRepository,
                authorizationQuery,
                clock
        );
    }

    private Jwt.Builder jwtBuilder(
            String subject,
            String identityType
    ) {

        return Jwt.withTokenValue("test-jwt-token-value")
                .header("alg", "RS256")
                .header("typ", "JWT")
                .claim("sub", subject)
                .claim("jti", TOKEN_ID.toString())
                .claim("iss", "urn:avera:auth:test")
                .claim("aud", List.of("avera-api"))
                .claim(
                        JwtClaimNames.IDENTITY_TYPE,
                        identityType
                )
                .claim(
                        JwtClaimNames.TOKEN_USE,
                        "access"
                )
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(600))
                .claim("nbf", NOW);
    }

    private Jwt jwt(
            String subject,
            String identityType
    ) {

        return jwtBuilder(subject, identityType)
                .claim(
                        JwtClaimNames.SESSION_ID,
                        SESSION_ID.toString()
                )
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

        boolean active = status == IdentityStatus.ACTIVE;

        when(identity.isActive())
                .thenReturn(active);

        if (active) {

            when(identity.getIdentityType())
                    .thenReturn(type);
        }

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

    private AuthSession createSession(
            IdentityType type,
            Instant createdAt,
            Instant idleExpiresAt,
            Instant absoluteExpiresAt
    ) {

        return AuthSession.create(
                IDENTITY_ID,
                type,
                1,
                "Test device",
                createdAt,
                idleExpiresAt,
                absoluteExpiresAt
        );
    }

    private void mockSession(AuthSession session) {

        when(sessionRepository.findByIdAndIdentityId(
                SESSION_ID,
                IDENTITY_ID
        )).thenReturn(Optional.of(session));
    }

    private AuthSession mockUsableSession(
            IdentityType type
    ) {

        AuthSession session = createSession(
                type,
                NOW.minusSeconds(60),
                NOW.plusSeconds(3600),
                NOW.plusSeconds(86400)
        );

        mockSession(session);

        return session;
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

        mockUsableSession(IdentityType.CUSTOMER);

        when(authorizationQuery.findBasePermissions(
                IDENTITY_ID
        )).thenReturn(Set.of(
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

        assertEquals(
                IDENTITY_ID,
                principal.identityId()
        );

        assertEquals(
                TOKEN_ID,
                principal.tokenId()
        );

        assertEquals(
                SESSION_ID,
                principal.sessionId()
        );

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

        verify(sessionRepository)
                .findByIdAndIdentityId(
                        SESSION_ID,
                        IDENTITY_ID
                );
    }

    // 2. Authenticate active staff.

    @Test
    void authenticatesActiveStaff() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        mockUsableSession(IdentityType.STAFF);

        when(authorizationQuery.findBasePermissions(
                IDENTITY_ID
        )).thenReturn(Set.of(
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
                SESSION_ID,
                principal.sessionId()
        );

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
                sessionRepository,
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
                sessionRepository,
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
                sessionRepository,
                authorizationQuery
        );
    }

    // 6. Reject identity type mismatch.

    @Test
    void rejectsIdentityTypeMismatch() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verify(identityRepository)
                .findById(IDENTITY_ID);

        verifyNoInteractions(
                credentialRepository,
                sessionRepository,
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

        verifyNoInteractions(
                sessionRepository,
                authorizationQuery
        );
    }

    // 8. Reject mandatory password change.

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

        verifyNoInteractions(
                sessionRepository,
                authorizationQuery
        );
    }

    // 9. No implicit business permissions.

    @Test
    void authenticatesStaffWithoutBusinessPermissions() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        mockUsableSession(IdentityType.STAFF);

        when(authorizationQuery.findBasePermissions(
                IDENTITY_ID
        )).thenReturn(Set.of());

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

    // 10. Retrieve current permissions every time.

    @Test
    void retrievesCurrentPermissionsOnEveryRequest() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        mockUsableSession(IdentityType.STAFF);

        when(authorizationQuery.findBasePermissions(
                IDENTITY_ID
        )).thenReturn(
                Set.of("STAFF_CREATE"),
                Set.of()
        );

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

        verify(sessionRepository, times(2))
                .findByIdAndIdentityId(
                        SESSION_ID,
                        IDENTITY_ID
                );
    }

    // 11. Reject malformed identity ID.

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
                sessionRepository,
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
                sessionRepository,
                authorizationQuery
        );
    }

    // 13. Reject missing session ID.

    @Test
    void rejectsMissingSessionId() {

        Jwt jwt = jwtBuilder(
                IDENTITY_ID.toString(),
                "CUSTOMER"
        ).build();

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(jwt)
        );

        verifyNoInteractions(
                identityRepository,
                credentialRepository,
                sessionRepository,
                authorizationQuery
        );
    }

    // 14. Reject malformed session ID.

    @Test
    void rejectsMalformedSessionId() {

        Jwt jwt = jwtBuilder(
                IDENTITY_ID.toString(),
                "CUSTOMER"
        ).claim(
                JwtClaimNames.SESSION_ID,
                "invalid-session-id"
        ).build();

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(jwt)
        );

        verifyNoInteractions(
                identityRepository,
                credentialRepository,
                sessionRepository,
                authorizationQuery
        );
    }

    // 15. Reject non-string session ID.

    @Test
    void rejectsNonStringSessionId() {

        Jwt jwt = jwtBuilder(
                IDENTITY_ID.toString(),
                "CUSTOMER"
        ).claim(
                JwtClaimNames.SESSION_ID,
                12345
        ).build();

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(jwt)
        );

        verifyNoInteractions(
                identityRepository,
                credentialRepository,
                sessionRepository,
                authorizationQuery
        );
    }

    // 16. Reject noncanonical session ID.

    @Test
    void rejectsNonCanonicalSessionId() {

        Jwt jwt = jwtBuilder(
                IDENTITY_ID.toString(),
                "CUSTOMER"
        ).claim(
                JwtClaimNames.SESSION_ID,
                "ABCDEF12-1234-4567-89AB-ABCDEF123456"
                        .toUpperCase(Locale.ROOT)
        ).build();

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(jwt)
        );

        verifyNoInteractions(
                identityRepository,
                credentialRepository,
                sessionRepository,
                authorizationQuery
        );
    }

    // 17. Reject unknown session.

    @Test
    void rejectsUnknownSession() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        when(sessionRepository.findByIdAndIdentityId(
                SESSION_ID,
                IDENTITY_ID
        )).thenReturn(Optional.empty());

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 18. Reject session belonging to another identity.

    @Test
    void rejectsSessionNotOwnedByAuthenticatedIdentity() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        UUID foreignSessionId = UUID.randomUUID();

        Jwt jwt = jwtBuilder(
                IDENTITY_ID.toString(),
                "CUSTOMER"
        ).claim(
                JwtClaimNames.SESSION_ID,
                foreignSessionId.toString()
        ).build();

        when(sessionRepository.findByIdAndIdentityId(
                foreignSessionId,
                IDENTITY_ID
        )).thenReturn(Optional.empty());

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(jwt)
        );

        verify(sessionRepository)
                .findByIdAndIdentityId(
                        foreignSessionId,
                        IDENTITY_ID
                );

        verifyNoInteractions(authorizationQuery);
    }

    // 19. Reject mismatched session identity type.

    @Test
    void rejectsSessionIdentityTypeMismatch() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        mockUsableSession(IdentityType.STAFF);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 20. Reject revoked session.

    @Test
    void rejectsRevokedSession() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = mockUsableSession(
                IdentityType.CUSTOMER
        );

        session.revoke(
                SessionRevocationReason.LOGOUT,
                NOW
        );

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 21. Reject replaced customer session.

    @Test
    void rejectsReplacedCustomerSession() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = mockUsableSession(
                IdentityType.CUSTOMER
        );

        session.revoke(
                SessionRevocationReason.SESSION_REPLACED,
                NOW
        );

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 22. Reject idle-expired session.

    @Test
    void rejectsIdleExpiredSession() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = createSession(
                IdentityType.CUSTOMER,
                NOW.minusSeconds(3600),
                NOW.minusSeconds(1),
                NOW.plusSeconds(3600)
        );

        mockSession(session);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 23. Reject idle expiration boundary.

    @Test
    void rejectsSessionAtIdleExpirationBoundary() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = createSession(
                IdentityType.CUSTOMER,
                NOW.minusSeconds(3600),
                NOW,
                NOW.plusSeconds(3600)
        );

        mockSession(session);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 24. Reject absolute-expired session.

    @Test
    void rejectsAbsoluteExpiredSession() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        AuthSession session = createSession(
                IdentityType.STAFF,
                NOW.minusSeconds(7200),
                NOW.minusSeconds(1),
                NOW.minusSeconds(1)
        );

        mockSession(session);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(staffJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 25. Reject absolute expiration boundary.

    @Test
    void rejectsSessionAtAbsoluteExpirationBoundary() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        AuthSession session = createSession(
                IdentityType.STAFF,
                NOW.minusSeconds(7200),
                NOW,
                NOW
        );

        mockSession(session);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(staffJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 26. Reject session explicitly marked expired.

    @Test
    void rejectsSessionWithExpiredStatus() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = createSession(
                IdentityType.CUSTOMER,
                NOW.minusSeconds(3600),
                NOW.minusSeconds(1),
                NOW.plusSeconds(3600)
        );

        session.expire(NOW);

        mockSession(session);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 27. Reject session created in the future.

    @Test
    void rejectsSessionCreatedInFuture() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = createSession(
                IdentityType.CUSTOMER,
                NOW.plusSeconds(60),
                NOW.plusSeconds(3600),
                NOW.plusSeconds(86400)
        );

        mockSession(session);

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(customerJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 28. Recheck session status on every request.

    @Test
    void rejectsPreviouslyAuthenticatedSessionAfterRevocation() {

        mockIdentity(
                IdentityType.CUSTOMER,
                IdentityStatus.ACTIVE
        );

        AuthSession session = mockUsableSession(
                IdentityType.CUSTOMER
        );

        when(authorizationQuery.findBasePermissions(
                IDENTITY_ID
        )).thenReturn(Set.of(
                "CUSTOMER_PROFILE_READ_SELF"
        ));

        Jwt jwt = customerJwt();

        AbstractAuthenticationToken first =
                converter.convert(jwt);

        assertTrue(first.isAuthenticated());

        session.revoke(
                SessionRevocationReason.LOGOUT,
                NOW
        );

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(jwt)
        );

        verify(sessionRepository, times(2))
                .findByIdAndIdentityId(
                        SESSION_ID,
                        IDENTITY_ID
                );

        verify(authorizationQuery, times(1))
                .findBasePermissions(IDENTITY_ID);
    }

    // 29. Reject compromised session after refresh reuse.

    @Test
    void rejectsSessionRevokedForRefreshTokenReuse() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        AuthSession session = mockUsableSession(
                IdentityType.STAFF
        );

        session.revoke(
                SessionRevocationReason.REFRESH_TOKEN_REUSE,
                NOW
        );

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(staffJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }

    // 30. Reject session revoked after password reset.

    @Test
    void rejectsSessionRevokedAfterPasswordReset() {

        mockIdentity(
                IdentityType.STAFF,
                IdentityStatus.ACTIVE
        );

        mockStaffCredential(false);

        AuthSession session = mockUsableSession(
                IdentityType.STAFF
        );

        session.revoke(
                SessionRevocationReason.PASSWORD_RESET,
                NOW
        );

        assertThrows(
                InvalidBearerTokenException.class,
                () -> converter.convert(staffJwt())
        );

        verifyNoInteractions(authorizationQuery);
    }
}