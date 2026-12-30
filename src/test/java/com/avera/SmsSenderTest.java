package com.avera;


import com.avera.auth.internal.otp.OtpPurpose;

import com.avera.auth.internal.sms.*;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class SmsSenderTest {

    private static final Instant NOW =
            Instant.parse("2026-12-30T10:00:00Z");

    private static final String MOBILE =
            "+12025550140";

    private static final String OTP =
            "012345";

    private final Clock clock =
            Clock.fixed(NOW, ZoneOffset.UTC);

    private final SmsSender developmentSender =
            new DevelopmentSmsSender(clock);

    private final SmsSender disabledSender =
            new DisabledSmsSender();


    @Test
    void simulatesValidOtpDelivery() {

        SmsMessage message = createMessage(
                NOW.plusSeconds(300)
        );

        assertEquals(
                SmsDeliveryResult.SIMULATED,
                developmentSender.send(message)
        );
    }


    @Test
    void rejectsExpiredOtpMessage() {

        SmsMessage message = createMessage(
                NOW.minusSeconds(1)
        );

        assertEquals(
                SmsDeliveryResult.REJECTED,
                developmentSender.send(message)
        );
    }


    @Test
    void rejectsMessageAtExactExpiryTime() {

        SmsMessage message = createMessage(NOW);

        assertEquals(
                SmsDeliveryResult.REJECTED,
                developmentSender.send(message)
        );
    }


    @Test
    void disabledSenderDoesNotSimulateDelivery() {

        SmsMessage message = createMessage(
                NOW.plusSeconds(300)
        );

        assertEquals(
                SmsDeliveryResult.DISABLED,
                disabledSender.send(message)
        );
    }


    @Test
    void rejectsInvalidMobileNumber() {

        assertThrows(
                IllegalArgumentException.class,

                () -> new SmsMessage(

                        UUID.randomUUID(),

                        "invalid-mobile",

                        OTP,

                        OtpPurpose.CUSTOMER_LOGIN,

                        NOW.plusSeconds(300)
                )
        );
    }


    @Test
    void rejectsInvalidOtp() {

        assertThrows(
                IllegalArgumentException.class,

                () -> new SmsMessage(

                        UUID.randomUUID(),

                        MOBILE,

                        "ABCDEF",

                        OtpPurpose.CUSTOMER_LOGIN,

                        NOW.plusSeconds(300)
                )
        );
    }


    @Test
    void preservesLeadingZeroInOtp() {

        SmsMessage message = createMessage(
                NOW.plusSeconds(300)
        );

        assertEquals("012345", message.otp());
    }


    @Test
    void doesNotExposeSensitiveDataInToString() {

        SmsMessage message = createMessage(
                NOW.plusSeconds(300)
        );

        String output = message.toString();

        assertFalse(output.contains(OTP));

        assertFalse(output.contains(MOBILE));

        assertFalse(
                output.contains(
                        message.challengeId().toString()
                )
        );
    }


    private SmsMessage createMessage(Instant expiresAt) {

        return new SmsMessage(

                UUID.randomUUID(),

                MOBILE,

                OTP,

                OtpPurpose.CUSTOMER_LOGIN,

                expiresAt
        );
    }
}