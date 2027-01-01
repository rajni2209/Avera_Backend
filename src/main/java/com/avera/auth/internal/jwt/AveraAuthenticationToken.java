package com.avera.auth.internal.jwt;

import com.avera.auth.api.AveraPrincipal;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.Transient;

import java.util.Collection;
import java.util.Objects;

@Transient
final class AveraAuthenticationToken
        extends AbstractAuthenticationToken {

    private final AveraPrincipal principal;

    AveraAuthenticationToken(
            AveraPrincipal principal,
            Collection<? extends GrantedAuthority> authorities
    ) {

        super(authorities);

        this.principal = Objects.requireNonNull(principal);

        super.setAuthenticated(true);
    }

    @Override
    public AveraPrincipal getPrincipal() {

        return principal;
    }

    @Override
    public Object getCredentials() {

        return null;
    }

    @Override
    public void setAuthenticated(boolean authenticated) {

        if (authenticated) {

            throw new IllegalArgumentException(
                    "Cannot manually mark authentication as trusted"
            );
        }

        super.setAuthenticated(false);
    }
}