package com.avera.auth.internal.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Map;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(
        {StaffPasswordProperties.class,
        StaffLoginRateLimitProperties.class
        })
class StaffPasswordConfig {

    private static final String ENCODER_ID =
            "argon2id-v1";

    private static final int SALT_LENGTH = 16;

    private static final int HASH_LENGTH = 32;

    private static final int PARALLELISM = 1;

    private static final int MEMORY_COST = 19 * 1024;

    private static final int ITERATIONS = 2;


    @Bean
    PasswordEncoder staffPasswordEncoder() {

        PasswordEncoder argon2Encoder =
                new Argon2PasswordEncoder(
                        SALT_LENGTH,
                        HASH_LENGTH,
                        PARALLELISM,
                        MEMORY_COST,
                        ITERATIONS
                );


        return new DelegatingPasswordEncoder(
                ENCODER_ID,
                Map.of(ENCODER_ID, argon2Encoder)
        );
    }
}