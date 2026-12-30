package com.avera.auth.internal.sms;

import org.springframework.boot.context.properties.EnableConfigurationProperties;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(SmsProperties.class)
public class SmsConfig {

    @Bean
    SmsSender smsSender(
            SmsProperties properties,
            Environment environment
    ) {

        return switch (properties.mode()) {

            case DEVELOPMENT -> {

                boolean developmentAllowed =
                        environment.acceptsProfiles(
                                Profiles.of(
                                        "dev & !prod & !test"
                                )
                        );

                if (!developmentAllowed) {

                    throw new IllegalStateException(
                            "Development SMS simulation "
                                    + "is not allowed in this environment"
                    );
                }

                yield new DevelopmentSmsSender(
                        Clock.systemUTC()
                );
            }

            case DISABLED ->
                    new DisabledSmsSender();
        };
    }
}