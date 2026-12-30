package com.avera;


import com.avera.auth.internal.sms.DevelopmentSmsSender;
import com.avera.auth.internal.sms.DisabledSmsSender;
import com.avera.auth.internal.sms.SmsConfig;
import com.avera.auth.internal.sms.SmsSender;
import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class SmsConfigurationTest {

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner()
                    .withUserConfiguration(SmsConfig.class);


    @Test
    void createsDevelopmentSenderForDevProfile() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("dev")
                )

                .withPropertyValues(
                        "avera.auth.sms.mode=DEVELOPMENT"
                )

                .run(context -> {

                    assertThat(context)
                            .hasSingleBean(SmsSender.class);

                    assertThat(
                            context.getBean(SmsSender.class)
                    ).isInstanceOf(
                            DevelopmentSmsSender.class
                    );
                });
    }


    @Test
    void createsDisabledSenderForProduction() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("prod")
                )

                .withPropertyValues(
                        "avera.auth.sms.mode=DISABLED"
                )

                .run(context -> {

                    assertThat(context)
                            .hasSingleBean(SmsSender.class);

                    assertThat(
                            context.getBean(SmsSender.class)
                    ).isInstanceOf(
                            DisabledSmsSender.class
                    );
                });
    }


    @Test
    void rejectsDevelopmentSenderInProduction() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("prod")
                )

                .withPropertyValues(
                        "avera.auth.sms.mode=DEVELOPMENT"
                )

                .run(context -> {

                    assertThat(context).hasFailed();

                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(
                                    IllegalStateException.class
                            );
                });
    }


    @Test
    void rejectsDevelopmentSenderWhenDevAndProdAreActive() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles(
                                        "dev", "prod"
                                )
                )

                .withPropertyValues(
                        "avera.auth.sms.mode=DEVELOPMENT"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsDevelopmentSenderInTestProfile() {

        contextRunner

                .withInitializer(context ->
                        context.getEnvironment()
                                .setActiveProfiles("test")
                )

                .withPropertyValues(
                        "avera.auth.sms.mode=DEVELOPMENT"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsUnsupportedSmsMode() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.sms.mode=INVALID_PROVIDER"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }
}