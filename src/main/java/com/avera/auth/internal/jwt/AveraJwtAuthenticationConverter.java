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

import lombok.RequiredArgsConstructor;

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

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class AveraJwtAuthenticationConverter
        implements Converter<Jwt, AbstractAuthenticationToken> {

    private final AuthIdentityRepository identityRepository;

    private final PasswordCredentialRepository credentialRepository;

    private final AuthorizationQuery authorizationQuery;


    @Override
    @Transactional(
            readOnly = true,
            isolation = Isolation.REPEATABLE_READ
    )
    public AbstractAuthenticationToken convert(Jwt jwt) {

        // 1. Extract verified identity information.

        UUID identityId = parseUuid(jwt.getSubject());

        UUID tokenId = parseUuid(jwt.getId());

        IdentityType identityType = resolveIdentityType(jwt);


        // 2. Retrieve the current identity.

        AuthIdentity identity = identityRepository
                .findById(identityId)
                .orElseThrow(this::invalidToken);


        // 3. Ensure the token belongs to the correct identity type.

        if (identity.getIdentityType() != identityType) {

            throw invalidToken();
        }


        // 4. Only active accounts can authenticate.

        if (identity.getStatus() != IdentityStatus.ACTIVE) {

            throw invalidToken();
        }


        // 5. Apply staff-specific authentication restrictions.

        if (identityType == IdentityType.STAFF) {

            validateStaffCredentials(identityId);
        }


        // 6. Retrieve current permissions from PostgreSQL.

        Set<String> permissions =
                authorizationQuery.findBasePermissions(identityId);


        // 7. Construct granted authorities.

        Set<GrantedAuthority> authorities =
                new LinkedHashSet<>();

        String identityAuthority =
                identityType == IdentityType.CUSTOMER

                        ? AuthAuthorities.CUSTOMER

                        : AuthAuthorities.STAFF;

        authorities.add(
                new SimpleGrantedAuthority(identityAuthority)
        );


        for (String permission : permissions) {

            authorities.add(
                    new SimpleGrantedAuthority(
                            AuthAuthorities.permission(permission)
                    )
            );
        }


        // Preserve Spring Security's bearer authentication factor.

        authorities.add(
                FactorGrantedAuthority.fromAuthority(
                        FactorGrantedAuthority.BEARER_AUTHORITY
                )
        );


        // 8. Create authenticated principal.

        AveraPrincipal principal = new AveraPrincipal(

                identityId,

                identityType,

                tokenId
        );


        // 9. Return trusted authentication object.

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

        Object identityType = jwt.getClaims()
                .get(JwtClaimNames.IDENTITY_TYPE);

        if (IdentityType.CUSTOMER.name().equals(identityType)) {

            return IdentityType.CUSTOMER;
        }

        if (IdentityType.STAFF.name().equals(identityType)) {

            return IdentityType.STAFF;
        }

        throw invalidToken();
    }


    private UUID parseUuid(String value) {

        if (value == null || value.length() != 36) {

            throw invalidToken();
        }

        try {

            UUID uuid = UUID.fromString(value);

            if (!uuid.toString().equals(value)) {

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