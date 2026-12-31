package com.avera.auth.internal.config;

import com.avera.auth.internal.password.StaffPasswordPolicy;
import com.avera.auth.internal.password.StaffPasswordService;

import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

class StaffPasswordConfigurationTest {

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner()

                    .withUserConfiguration(

                            StaffPasswordConfig.class,

                            StaffPasswordPolicy.class,

                            StaffPasswordService.class
                    )

                    .withPropertyValues(

                            "avera.auth.password.min-length=15",

                            "avera.auth.password.max-length=128",
                            "avera.auth.staff-login.max-attempts-per-account=10",

                            "avera.auth.staff-login.account-window-seconds=900",

                            "avera.auth.staff-login.max-attempts-per-ip=60",

                            "avera.auth.staff-login.ip-window-seconds=900"
                    );


    @Test
    void createsPasswordSecurityBeans() {

        contextRunner.run(context -> {

            assertThat(context)
                    .hasSingleBean(StaffPasswordProperties.class);

            assertThat(context)
                    .hasSingleBean(PasswordEncoder.class);

            assertThat(context)
                    .hasSingleBean(StaffPasswordPolicy.class);

            assertThat(context)
                    .hasSingleBean(StaffPasswordService.class);
        });
    }


    @Test
    void loadsConfiguredPasswordPolicy() {

        contextRunner.run(context -> {

            StaffPasswordProperties properties =
                    context.getBean(
                            StaffPasswordProperties.class
                    );


            assertThat(properties.minLength())
                    .isEqualTo(15);

            assertThat(properties.maxLength())
                    .isEqualTo(128);
        });
    }


    @Test
    void configuredEncoderHashesAndMatchesPassword() {

        contextRunner.run(context -> {

            StaffPasswordService passwordService =
                    context.getBean(
                            StaffPasswordService.class
                    );


            String password =
                    "Mountain River Coffee";


            String encodedPassword =
                    passwordService.encodeNewPassword(
                            password
                    );


            assertThat(encodedPassword)

                    .startsWith(
                            "{argon2id-v1}$argon2id$"
                    );


            assertThat(

                    passwordService.matches(

                            password,

                            encodedPassword
                    )

            ).isTrue();
        });
    }


    @Test
    void rejectsInsecureMinimumPasswordLength() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.password.min-length=6"
                )

                .run(context ->

                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsMaximumLengthBelowMinimumPolicy() {

        contextRunner

                .withPropertyValues(

                        "avera.auth.password.min-length=100",

                        "avera.auth.password.max-length=64"
                )

                .run(context ->

                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsUnsupportedMaximumLength() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.password.max-length=1000"
                )

                .run(context ->

                        assertThat(context).hasFailed()
                );
    }
}