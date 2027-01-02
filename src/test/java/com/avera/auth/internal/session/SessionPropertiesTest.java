package com.avera.auth.internal.session;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class SessionPropertiesTest {

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner()

                    .withUserConfiguration(SessionConfig.class)

                    .withPropertyValues(
                            "avera.auth.session.customer.max-active-sessions=1",
                            "avera.auth.session.customer.idle-timeout=90d",
                            "avera.auth.session.customer.absolute-timeout=180d",

                            "avera.auth.session.staff.max-active-sessions=2",
                            "avera.auth.session.staff.idle-timeout=12h",
                            "avera.auth.session.staff.absolute-timeout=7d",

                            "avera.auth.session.selection-challenge-validity=5m"
                    );


    @Test
    void loadsConfirmedSessionPolicy() {

        contextRunner.run(context -> {

            assertThat(context).hasNotFailed();

            SessionProperties properties =
                    context.getBean(SessionProperties.class);

            assertThat(properties.customer().maxActiveSessions())
                    .isEqualTo(1);

            assertThat(properties.customer().idleTimeout())
                    .isEqualTo(Duration.ofDays(90));

            assertThat(properties.customer().absoluteTimeout())
                    .isEqualTo(Duration.ofDays(180));

            assertThat(properties.staff().maxActiveSessions())
                    .isEqualTo(2);

            assertThat(properties.staff().idleTimeout())
                    .isEqualTo(Duration.ofHours(12));

            assertThat(properties.staff().absoluteTimeout())
                    .isEqualTo(Duration.ofDays(7));

            assertThat(properties.selectionChallengeValidity())
                    .isEqualTo(Duration.ofMinutes(5));
        });
    }


    @Test
    void rejectsMultipleCustomerSessions() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.customer.max-active-sessions=2"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsMoreThanTwoStaffSessions() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.staff.max-active-sessions=3"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsStaffLimitOfOne() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.staff.max-active-sessions=1"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsZeroIdleTimeout() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.customer.idle-timeout=0s"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsNegativeIdleTimeout() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.staff.idle-timeout=-1h"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsZeroAbsoluteTimeout() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.staff.absolute-timeout=0s"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsIdleTimeoutBeyondAbsoluteTimeout() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.customer.idle-timeout=181d"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void allowsEqualIdleAndAbsoluteTimeouts() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.staff.idle-timeout=7d"
                )

                .run(context ->
                        assertThat(context).hasNotFailed()
                );
    }


    @Test
    void rejectsZeroChallengeValidity() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.selection-challenge-validity=0s"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsNegativeChallengeValidity() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.selection-challenge-validity=-1m"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsChallengeValidityBeyondFiveMinutes() {

        contextRunner

                .withPropertyValues(
                        "avera.auth.session.selection-challenge-validity=6m"
                )

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }


    @Test
    void rejectsMissingSessionConfiguration() {

        new ApplicationContextRunner()

                .withUserConfiguration(SessionConfig.class)

                .run(context ->
                        assertThat(context).hasFailed()
                );
    }
}