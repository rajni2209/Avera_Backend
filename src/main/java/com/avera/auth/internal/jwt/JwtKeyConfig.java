package com.avera.auth.internal.jwt;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

@Configuration(proxyBeanMethods = false)
@Profile("(dev | test) & !prod")
@EnableConfigurationProperties(JwtProperties.class)
public class JwtKeyConfig {

    private static final int RSA_KEY_SIZE = 3072;

    @Bean
    KeyPair jwtSigningKeyPair() {

        try {

            KeyPairGenerator generator =
                    KeyPairGenerator.getInstance("RSA");

            generator.initialize(
                    RSA_KEY_SIZE,
                    new SecureRandom()
            );

            return generator.generateKeyPair();

        } catch (GeneralSecurityException exception) {

            throw new IllegalStateException(
                    "Unable to initialize JWT signing keys",
                    exception
            );
        }
    }

    @Bean
    JwtEncoder jwtEncoder(

            @Qualifier("jwtSigningKeyPair")
            KeyPair signingKeyPair

    ) {

        RSAPublicKey publicKey =
                (RSAPublicKey) signingKeyPair.getPublic();

        RSAPrivateKey privateKey =
                (RSAPrivateKey) signingKeyPair.getPrivate();

        return NimbusJwtEncoder
                .withKeyPair(publicKey, privateKey)
                .algorithm(SignatureAlgorithm.RS256)
                .build();
    }
}