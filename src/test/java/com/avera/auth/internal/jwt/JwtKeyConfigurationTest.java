package com.avera.auth.internal.jwt;

import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import java.time.Clock;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class JwtKeyConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    static class TestClockConfig {

        @Bean("otpClock")
        Clock clock() {

            return Clock.systemUTC();
        }
    }

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner()

                    .withUserConfiguration(
                            JwtKeyConfig.class,
                            TestClockConfig.class
                    )

                    .withPropertyValues(
                            "avera.auth.jwt.issuer=urn:avera:auth:test",
                            "avera.auth.jwt.audience=avera-api",
                            "avera.auth.jwt.access-token-validity-seconds=600"
                    );


    @Test
    void bindsJwtConfiguration() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )

                .run(context -> {

                    JwtProperties properties =
                            context.getBean(JwtProperties.class);

                    assertThat(properties.issuer())
                            .isEqualTo("urn:avera:auth:test");

                    assertThat(properties.audience())
                            .isEqualTo("avera-api");

                    assertThat(properties.accessTokenValiditySeconds())
                            .isEqualTo(600);
                });
    }


    @Test
    void generatesRsaSigningKeys() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )

                .run(context -> {

                    KeyPair keyPair = context.getBean(
                            "jwtSigningKeyPair",
                            KeyPair.class
                    );

                    assertThat(keyPair.getPrivate())
                            .isNotNull();

                    assertThat(keyPair.getPublic())
                            .isInstanceOf(RSAPublicKey.class);

                    RSAPublicKey publicKey =
                            (RSAPublicKey) keyPair.getPublic();

                    assertThat(publicKey.getModulus().bitLength())
                            .isEqualTo(3072);
                });
    }


    @Test
    void signsJwtThatCanBeVerifiedUsingPublicKey() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )

                .run(context -> {

                    JwtEncoder encoder =
                            context.getBean(JwtEncoder.class);

                    KeyPair keyPair = context.getBean(
                            "jwtSigningKeyPair",
                            KeyPair.class
                    );

                    String subject =
                            UUID.randomUUID().toString();

                    Instant now = Instant.now()
                            .truncatedTo(ChronoUnit.SECONDS);


                    JwtClaimsSet claims =
                            JwtClaimsSet.builder()

                                    .issuer("urn:avera:auth:test")

                                    .subject(subject)

                                    .audience(List.of("avera-api"))

                                    .issuedAt(now)

                                    .expiresAt(now.plusSeconds(600))

                                    .build();


                    JwsHeader header =
                            JwsHeader.with(
                                    SignatureAlgorithm.RS256
                            ).build();


                    Jwt encoded = encoder.encode(
                            JwtEncoderParameters.from(
                                    header,
                                    claims
                            )
                    );


                    JwtDecoder decoder =
                            NimbusJwtDecoder.withPublicKey(
                                    (RSAPublicKey) keyPair.getPublic()
                            ).build();


                    Jwt decoded = decoder.decode(
                            encoded.getTokenValue()
                    );


                    assertThat(decoded.getSubject())
                            .isEqualTo(subject);

                    assertThat(decoded.getAudience())
                            .containsExactly("avera-api");

                    assertThat(decoded.getExpiresAt())
                            .isEqualTo(now.plusSeconds(600));

                    assertThat(decoded.getHeaders().get("alg"))
                            .isEqualTo("RS256");
                });
    }


    @Test
    void rejectsInvalidAccessTokenValidity() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )

                .withPropertyValues(
                        "avera.auth.jwt.access-token-validity-seconds=3600"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void enablesJwtKeysInDevelopmentProfile() {

        contextRunner
                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("dev")
                )
                .run(context -> {

                    assertThat(context)
                            .hasSingleBean(JwtEncoder.class)
                            .hasSingleBean(JwtDecoder.class)
                            .hasSingleBean(JwtProperties.class)
                            .hasBean("jwtSigningKeyPair");
                });
    }


    @Test
    void doesNotGenerateKeysInProduction() {

        contextRunner
                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("prod")
                )
                .run(context -> {

                    assertThat(context)
                            .hasNotFailed()
                            .doesNotHaveBean(JwtEncoder.class)
                            .doesNotHaveBean(JwtDecoder.class)
                            .doesNotHaveBean(JwtProperties.class)
                            .doesNotHaveBean("jwtSigningKeyPair");
                });
    }


    @Test
    void productionProfileOverridesLocalKeyConfiguration() {

        List<List<String>> profileCombinations = List.of(

                List.of("test", "prod"),

                List.of("dev", "prod"),

                List.of("dev", "test", "prod"),

                List.of("prod", "dev"),

                List.of("prod", "test")
        );

        for (List<String> profiles : profileCombinations) {

            contextRunner
                    .withInitializer(context ->
                            context.getEnvironment()
                                    .setActiveProfiles(
                                            profiles.toArray(String[]::new)
                                    )
                    )
                    .run(context -> {

                        assertThat(context)
                                .hasNotFailed()
                                .doesNotHaveBean(JwtEncoder.class)
                                .doesNotHaveBean(JwtDecoder.class)
                                .doesNotHaveBean(JwtProperties.class)
                                .doesNotHaveBean("jwtSigningKeyPair");
                    });
        }
    }


    @Test
    void doesNotGenerateKeysWithoutActiveProfile() {

        contextRunner.run(context -> {

            assertThat(context)
                    .hasNotFailed()
                    .doesNotHaveBean(JwtEncoder.class)
                    .doesNotHaveBean(JwtDecoder.class)
                    .doesNotHaveBean(JwtProperties.class)
                    .doesNotHaveBean("jwtSigningKeyPair");
        });
    }

    @Test
    void generatesIndependentKeysForSeparateApplicationContexts() {

        contextRunner
                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )
                .run(firstContext -> {

                    KeyPair firstKeyPair =
                            firstContext.getBean(
                                    "jwtSigningKeyPair",
                                    KeyPair.class
                            );

                    contextRunner
                            .withInitializer(context ->
                                    context.getEnvironment()
                                            .setActiveProfiles("test")
                            )
                            .run(secondContext -> {

                                KeyPair secondKeyPair =
                                        secondContext.getBean(
                                                "jwtSigningKeyPair",
                                                KeyPair.class
                                        );

                                assertThat(
                                        firstKeyPair.getPublic()
                                                .getEncoded()
                                ).isNotEqualTo(
                                        secondKeyPair.getPublic()
                                                .getEncoded()
                                );
                            });
                });
    }


    @Test
    void rejectsBlankIssuer() {

        contextRunner
                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )
                .withPropertyValues(
                        "avera.auth.jwt.issuer="
                )
                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsBlankAudience() {

        contextRunner
                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )
                .withPropertyValues(
                        "avera.auth.jwt.audience="
                )
                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsAccessTokenValidityBelowMinimum() {

        contextRunner
                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )
                .withPropertyValues(
                        "avera.auth.jwt.access-token-validity-seconds=59"
                )
                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void configuresJwtDecoderInTestProfile() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )

                .run(context -> {

                    assertThat(context)
                            .hasSingleBean(JwtEncoder.class);

                    assertThat(context)
                            .hasSingleBean(JwtDecoder.class);
                });
    }
}