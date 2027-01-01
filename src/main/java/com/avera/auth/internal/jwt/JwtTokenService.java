package com.avera.auth.internal.jwt;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.api.IdentityType;
import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.common.api.AveraException;
import com.avera.auth.api.AccessToken;
import com.avera.auth.api.CustomerAccessTokenIssuer;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;


import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

@Service
@Profile("(dev | test) & !prod")
public class JwtTokenService implements CustomerAccessTokenIssuer {

    private final JwtEncoder jwtEncoder;

    private final JwtProperties properties;

    private final Clock clock;


    public JwtTokenService(

            JwtEncoder jwtEncoder,

            JwtProperties properties,

            @Qualifier("otpClock") Clock clock

    ) {

        this.jwtEncoder = jwtEncoder;

        this.properties = properties;

        this.clock = clock;
    }


    @Override
    public AccessToken issueForCustomer(

            CustomerAuthenticationResult authentication

    ) {

        Objects.requireNonNull(authentication);

        return generateAccessToken(

                authentication.identityId(),

                IdentityType.CUSTOMER
        );
    }


    public AccessToken issueForStaff(

            StaffAuthenticationResult authentication

    ) {

        Objects.requireNonNull(authentication);


        if (authentication.status()
                != StaffAuthenticationStatus.PASSWORD_VERIFIED) {

            throw new AveraException(

                    AveraException.Kind.FORBIDDEN,

                    "PASSWORD_CHANGE_REQUIRED",

                    "Password change is required before access can be granted."
            );
        }


        return generateAccessToken(

                authentication.identityId(),

                IdentityType.STAFF
        );
    }


    private AccessToken generateAccessToken(

            UUID identityId,

            IdentityType identityType

    ) {

        Objects.requireNonNull(identityId);

        Objects.requireNonNull(identityType);


        Instant issuedAt = clock.instant()
                .truncatedTo(ChronoUnit.SECONDS);


        Instant expiresAt = issuedAt.plusSeconds(

                properties.accessTokenValiditySeconds()
        );


        String tokenId = UUID.randomUUID().toString();


        JwtClaimsSet claims = JwtClaimsSet.builder()

                .issuer(properties.issuer())

                .subject(identityId.toString())

                .audience(List.of(properties.audience()))

                .issuedAt(issuedAt)

                .notBefore(issuedAt)

                .expiresAt(expiresAt)

                .id(tokenId)

                .claim(
                        JwtClaimNames.IDENTITY_TYPE,
                        identityType.name()
                )

                .claim(
                        JwtClaimNames.TOKEN_USE,
                        JwtClaimNames.ACCESS_TOKEN
                )

                .build();


        JwsHeader header = JwsHeader

                .with(SignatureAlgorithm.RS256)

                .type("JWT")

                .build();


        Jwt jwt = jwtEncoder.encode(

                JwtEncoderParameters.from(
                        header,
                        claims
                )
        );


        return new AccessToken(

                jwt.getTokenValue(),

                issuedAt,

                expiresAt,

                properties.accessTokenValiditySeconds()
        );
    }
}