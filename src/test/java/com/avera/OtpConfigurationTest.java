package com.avera;

import com.avera.auth.internal.config.OtpProperties;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
class OtpConfigurationTest {

    @Autowired
    private OtpProperties properties;


    @Test
    void loadsOtpConfiguration() {

        assertEquals(6, properties.length());

        assertEquals(
                Duration.ofMinutes(5),
                properties.validity()
        );

        assertEquals(
                Duration.ofSeconds(60),
                properties.resendCooldown()
        );

        assertEquals(
                5,
                properties.maxVerificationAttempts()
        );
    }


    @Test
    void loadsRequestRateLimits() {

        assertEquals(
                Duration.ofMinutes(15),
                properties.requestWindow()
        );

        assertEquals(
                5,
                properties.maxRequestsPerMobile()
        );

        assertEquals(
                30,
                properties.maxRequestsPerIp()
        );
    }


    @Test
    void loadsVerificationRateLimits() {

        assertEquals(
                Duration.ofMinutes(15),
                properties.verificationWindow()
        );

        assertEquals(
                10,
                properties.maxFailuresPerMobile()
        );

        assertEquals(
                60,
                properties.maxVerificationRequestsPerIp()
        );
    }


    @Test
    void validatesHmacKey() {

        assertTrue(properties.isHmacKeyValid());
    }


    @Test
    void doesNotExposeHmacKeyInToString() {

        assertFalse(
                properties.toString()
                        .contains(properties.hmacKey())
        );
    }
}