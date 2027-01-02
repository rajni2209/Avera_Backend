package com.avera.auth.internal.jwt;

import com.avera.auth.api.*;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.PasswordCredential;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.AuthSessionRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Profile;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

@Service
@Profile("(dev | test) & !prod")
public class AveraJwtAuthenticationConverter
        implements Converter<Jwt, AbstractAuthenticationToken> {

    private final AuthIdentityRepository identityRepository;
    private final PasswordCredentialRepository credentialRepository;
    private final AuthSessionRepository sessionRepository;
    private final AuthorizationQuery authorizationQuery;
    private final Clock clock;

    public AveraJwtAuthenticationConverter(
            AuthIdentityRepository identityRepository,
            PasswordCredentialRepository credentialRepository,
            AuthSessionRepository sessionRepository,
            AuthorizationQuery authorizationQuery,
            @Qualifier("otpClock") Clock clock
    ) {
        this.identityRepository = identityRepository;
        this.credentialRepository = credentialRepository;
        this.sessionRepository = sessionRepository;
        this.authorizationQuery = authorizationQuery;
        this.clock = clock;
    }

    @Override
    @Transactional(
            readOnly = true,
            isolation = Isolation.REPEATABLE_READ
    )
    public AbstractAuthenticationToken convert(Jwt jwt) {

        UUID identityId = parseUuid(jwt.getSubject());
        UUID tokenId = parseUuid(jwt.getId());

        UUID sessionId = parseUuid(
                jwt.getClaims().get("sid")
        );

        IdentityType identityType = resolveIdentityType(jwt);

        AuthIdentity identity = identityRepository
                .findById(identityId)
                .orElseThrow(this::invalidToken);

        if (!identity.isActive()
                || identity.getIdentityType() != identityType) {

            throw invalidToken();
        }

        if (identityType == IdentityType.STAFF) {
            validateStaffCredentials(identityId);
        }

        AuthSession session = sessionRepository
                .findByIdAndIdentityId(sessionId, identityId)
                .orElseThrow(this::invalidToken);

        if (session.getIdentityType() != identityType
                || !session.isUsableAt(clock.instant())) {

            throw invalidToken();
        }

        Set<String> permissions =
                authorizationQuery.findBasePermissions(
                        identityId
                );

        Set<GrantedAuthority> authorities =
                new LinkedHashSet<>();

        authorities.add(
                new SimpleGrantedAuthority(
                        identityType == IdentityType.CUSTOMER
                                ? AuthAuthorities.CUSTOMER
                                : AuthAuthorities.STAFF
                )
        );

        for (String permission : permissions) {
            authorities.add(
                    new SimpleGrantedAuthority(
                            AuthAuthorities.permission(permission)
                    )
            );
        }

        authorities.add(
                FactorGrantedAuthority.fromAuthority(
                        FactorGrantedAuthority.BEARER_AUTHORITY
                )
        );

        AveraPrincipal principal = new AveraPrincipal(
                identityId,
                identityType,
                tokenId,
                sessionId
        );

        return new AveraAuthenticationToken(
                principal,
                authorities
        );
    }

    private void validateStaffCredentials(UUID identityId) {

        PasswordCredential credential =
                credentialRepository.findById(identityId)
                        .orElseThrow(this::invalidToken);

        if (credential.isMustChangePassword()) {
            throw invalidToken();
        }
    }

    private IdentityType resolveIdentityType(Jwt jwt) {

        Object type = jwt.getClaims()
                .get(JwtClaimNames.IDENTITY_TYPE);

        if (IdentityType.CUSTOMER.name().equals(type)) {
            return IdentityType.CUSTOMER;
        }

        if (IdentityType.STAFF.name().equals(type)) {
            return IdentityType.STAFF;
        }

        throw invalidToken();
    }

    private UUID parseUuid(Object value) {

        if (!(value instanceof String text)
                || text.length() != 36) {

            throw invalidToken();
        }

        try {
            UUID uuid = UUID.fromString(text);

            if (!uuid.toString().equals(text)) {
                throw invalidToken();
            }

            return uuid;

        } catch (IllegalArgumentException exception) {
            throw invalidToken();
        }
    }

    private InvalidBearerTokenException invalidToken() {

        return new InvalidBearerTokenException(
                "Invalid access token."
        );
    }
}