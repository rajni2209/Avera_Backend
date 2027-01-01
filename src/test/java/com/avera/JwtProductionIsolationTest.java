package com.avera;

import com.avera.auth.internal.controller.AuthVerificationController;

import com.avera.auth.internal.jwt.JwtTokenService;

import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class JwtProductionIsolationTest {

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner()

                    .withUserConfiguration(

                            AuthVerificationController.class,

                            JwtTokenService.class
                    )

                    .withPropertyValues(

                            "avera.auth.otp.http-enabled=true",

                            "avera.auth.staff-login.http-enabled=true",

                            "avera.auth.jwt.issuer=avera-test",

                            "avera.auth.jwt.audience=avera-api-test",

                            "avera.auth.jwt.access-token-validity-seconds=900"
                    );


    @Test
    void excludesLocalJwtComponentsInProduction() {

        assertLocalComponentsExcluded("prod");
    }


    @Test
    void excludesLocalJwtComponentsInMixedDevelopmentAndProduction() {

        assertLocalComponentsExcluded(
                "dev",
                "prod"
        );
    }


    @Test
    void excludesLocalJwtComponentsInMixedTestAndProduction() {

        assertLocalComponentsExcluded(
                "test",
                "prod"
        );
    }


    @Test
    void excludesLocalJwtComponentsWhenAllProfilesAreActive() {

        assertLocalComponentsExcluded(
                "dev",
                "test",
                "prod"
        );
    }


    @Test
    void excludesLocalJwtComponentsWithoutActiveProfile() {

        assertLocalComponentsExcluded();
    }


    @Test
    void productionProfileExclusionDoesNotDependOnProfileOrder() {

        for (List<String> profiles : List.of(

                List.of("prod", "dev"),

                List.of("prod", "test"),

                List.of("prod", "dev", "test")
        )) {

            assertLocalComponentsExcluded(
                    profiles.toArray(String[]::new)
            );
        }
    }


    private void assertLocalComponentsExcluded(
            String... profiles
    ) {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles(profiles)
                )

                .run(context -> {

                    assertThat(context)
                            .hasNotFailed()
                            .doesNotHaveBean(
                                    AuthVerificationController.class
                            )
                            .doesNotHaveBean(
                                    JwtTokenService.class
                            )
                            .doesNotHaveBean(
                                    JwtEncoder.class
                            )
                            .doesNotHaveBean(
                                    JwtDecoder.class
                            );
                });
    }
}