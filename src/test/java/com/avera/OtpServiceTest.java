package com.avera;


import com.avera.auth.internal.config.OtpProperties;
import com.avera.auth.internal.otp.*;
import com.avera.auth.internal.sms.SmsDeliveryResult;
import com.avera.auth.internal.sms.SmsMessage;
import com.avera.auth.internal.sms.SmsSender;
import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.common.api.AveraException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import org.springframework.dao.DataAccessResourceFailureException;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class OtpServiceTest {

    private static final OtpPurpose PURPOSE =
            OtpPurpose.CUSTOMER_LOGIN;

    private static final String MOBILE =
            "+12025550140";

    private static final Instant NOW =
            Instant.parse("2026-12-30T10:00:00Z");

    private RedisOtpRepository repository;

    private SmsSender smsSender;

    private OtpHashService hashService;

    private OtpLookupKeyService lookupKeyService;

    private OtpService service;

    private InetAddress clientAddress;


    @BeforeEach
    void setUp() throws Exception {

        repository = mock(RedisOtpRepository.class);

        smsSender = mock(SmsSender.class);

        clientAddress = InetAddress.getByName("192.0.2.1");

        OtpProperties properties = new OtpProperties(

                6,
                Duration.ofMinutes(5),
                Duration.ofSeconds(60),
                5,
                Duration.ofMinutes(15),
                5,
                30,
                Duration.ofMinutes(15),
                10,
                60,

                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
        );

        OtpHmac hmac = new OtpHmac(properties);

        hashService = new OtpHashService(
                hmac,
                properties
        );

        lookupKeyService =
                new OtpLookupKeyService(hmac);

        service = new OtpService(

                new MobileNumberNormalizer(),

                new OtpGenerator(properties),

                hashService,

                lookupKeyService,

                repository,

                smsSender,

                properties,

                Clock.fixed(NOW, ZoneOffset.UTC)
        );
    }


    @Test
    void storesChallengeBeforeSubmittingSms() {

        givenChallengeCreated();

        when(smsSender.send(any()))
                .thenReturn(SmsDeliveryResult.ACCEPTED);

        OtpRequestReceipt receipt =
                service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                );

        ArgumentCaptor<OtpChallenge> challengeCaptor =
                ArgumentCaptor.forClass(OtpChallenge.class);

        ArgumentCaptor<SmsMessage> messageCaptor =
                ArgumentCaptor.forClass(SmsMessage.class);

        InOrder order = inOrder(repository, smsSender);

        order.verify(repository).issue(
                challengeCaptor.capture(),
                eq(clientIpKey())
        );

        order.verify(smsSender).send(
                messageCaptor.capture()
        );

        OtpChallenge challenge =
                challengeCaptor.getValue();

        SmsMessage message =
                messageCaptor.getValue();

        assertEquals(
                receipt.challengeId(),
                challenge.challengeId()
        );

        assertEquals(
                challenge.challengeId(),
                message.challengeId()
        );

        assertEquals(
                MOBILE,
                challenge.mobileNumber()
        );

        assertEquals(
                MOBILE,
                message.mobileNumber()
        );

        assertEquals(
                NOW.plusSeconds(300),
                receipt.expiresAt()
        );

        assertEquals(
                60L,
                receipt.resendCooldownSeconds()
        );

        assertEquals(
                OtpRequestReceipt.DeliveryStatus.SUBMITTED,
                receipt.deliveryStatus()
        );

        assertEquals(
                lookupKeyService.mobileKey(MOBILE),
                challenge.mobileKey()
        );

        assertEquals(
                hashService.hash(
                        PURPOSE,
                        challenge.challengeId(),
                        message.otp()
                ),
                challenge.otpHash()
        );
    }


    @Test
    void doesNotSendSmsDuringCooldown() {

        when(repository.issue(any(), anyString()))
                .thenReturn(OtpIssueResult.COOLDOWN);

        assertError(

                "OTP_RESEND_COOLDOWN",

                AveraException.Kind.TOO_MANY_REQUESTS,

                () -> service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                )
        );

        verifyNoInteractions(smsSender);
    }


    @Test
    void doesNotSendSmsWhenRateLimited() {

        when(repository.issue(any(), anyString()))
                .thenReturn(
                        OtpIssueResult.MOBILE_RATE_LIMITED
                );

        assertError(

                "OTP_RATE_LIMITED",

                AveraException.Kind.TOO_MANY_REQUESTS,

                () -> service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                )
        );

        verifyNoInteractions(smsSender);
    }


    @Test
    void cancelsChallengeWhenSmsIsRejected() {

        givenChallengeCreated();

        when(smsSender.send(any()))
                .thenReturn(SmsDeliveryResult.REJECTED);

        assertError(

                "OTP_DELIVERY_UNAVAILABLE",

                AveraException.Kind.SERVICE_UNAVAILABLE,

                () -> service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                )
        );

        ArgumentCaptor<OtpChallenge> captor =
                ArgumentCaptor.forClass(OtpChallenge.class);

        verify(repository).issue(
                captor.capture(),
                anyString()
        );

        verify(repository).cancel(
                captor.getValue()
        );
    }


    @Test
    void cancelsChallengeWhenSmsIsDisabled() {

        givenChallengeCreated();

        when(smsSender.send(any()))
                .thenReturn(SmsDeliveryResult.DISABLED);

        assertError(

                "OTP_DELIVERY_UNAVAILABLE",

                AveraException.Kind.SERVICE_UNAVAILABLE,

                () -> service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                )
        );

        verify(repository).cancel(any());
    }


    @Test
    void retainsChallengeWhenDeliveryIsUnknown() {

        givenChallengeCreated();

        when(smsSender.send(any()))
                .thenReturn(SmsDeliveryResult.UNKNOWN);

        OtpRequestReceipt receipt =
                service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                );

        assertEquals(
                OtpRequestReceipt.DeliveryStatus.UNCERTAIN,
                receipt.deliveryStatus()
        );

        verify(repository, never()).cancel(any());

        verify(smsSender, times(1)).send(any());
    }


    @Test
    void retainsChallengeAfterUnexpectedSmsException() {

        givenChallengeCreated();

        when(smsSender.send(any()))
                .thenThrow(
                        new IllegalStateException(
                                "TEST_PROVIDER_FAILURE"
                        )
                );

        OtpRequestReceipt receipt =
                service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                );

        assertEquals(
                OtpRequestReceipt.DeliveryStatus.UNCERTAIN,
                receipt.deliveryStatus()
        );

        verify(repository, never()).cancel(any());

        verify(smsSender, times(1)).send(any());
    }


    @Test
    void doesNotSendSmsWhenRedisIsUnavailable() {

        when(repository.issue(any(), anyString()))
                .thenThrow(
                        new DataAccessResourceFailureException(
                                "TEST_REDIS_FAILURE"
                        )
                );

        assertError(

                "OTP_SERVICE_UNAVAILABLE",

                AveraException.Kind.SERVICE_UNAVAILABLE,

                () -> service.requestCustomerOtp(
                        MOBILE,
                        clientAddress
                )
        );

        verifyNoInteractions(smsSender);
    }


    @Test
    void returnsTrustedMobileAfterSuccessfulVerification() {

        UUID challengeId = UUID.randomUUID();

        String otp = "012345";

        String expectedHash = hashService.hash(
                PURPOSE,
                challengeId,
                otp
        );

        when(repository.verifyAndConsume(

                PURPOSE,
                challengeId,
                expectedHash,
                clientIpKey()

        )).thenReturn(
                OtpVerification.verified(MOBILE)
        );

        OtpVerification verification =
                service.verifyCustomerOtp(
                        challengeId,
                        otp,
                        clientAddress
                );

        assertTrue(verification.isVerified());

        assertEquals(
                MOBILE,
                verification.mobileNumber()
        );

        verify(repository).verifyAndConsume(
                PURPOSE,
                challengeId,
                expectedHash,
                clientIpKey()
        );
    }


    @Test
    void rejectsIncorrectOtp() {

        when(repository.verifyAndConsume(
                any(),
                any(),
                anyString(),
                anyString()
        )).thenReturn(
                OtpVerification.failure(
                        OtpVerificationResult.INVALID_OTP
                )
        );

        assertError(

                "OTP_INVALID_OR_EXPIRED",

                AveraException.Kind.BAD_REQUEST,

                () -> service.verifyCustomerOtp(
                        UUID.randomUUID(),
                        "123456",
                        clientAddress
                )
        );
    }


    @Test
    void rejectsExhaustedVerificationAttempts() {

        when(repository.verifyAndConsume(
                any(),
                any(),
                anyString(),
                anyString()
        )).thenReturn(
                OtpVerification.failure(
                        OtpVerificationResult.ATTEMPTS_EXCEEDED
                )
        );

        assertError(

                "OTP_RATE_LIMITED",

                AveraException.Kind.TOO_MANY_REQUESTS,

                () -> service.verifyCustomerOtp(
                        UUID.randomUUID(),
                        "123456",
                        clientAddress
                )
        );
    }


    @Test
    void countsMalformedOtpAgainstIpRateLimit() {

        when(repository.allowVerificationRequest(
                PURPOSE,
                clientIpKey()
        )).thenReturn(true);

        assertError(

                "OTP_INVALID_OR_EXPIRED",

                AveraException.Kind.BAD_REQUEST,

                () -> service.verifyCustomerOtp(
                        UUID.randomUUID(),
                        "ABCDEF",
                        clientAddress
                )
        );

        verify(repository).allowVerificationRequest(
                PURPOSE,
                clientIpKey()
        );

        verify(repository, never()).verifyAndConsume(
                any(),
                any(),
                anyString(),
                anyString()
        );
    }


    @Test
    void rejectsMalformedOtpWhenIpIsRateLimited() {

        when(repository.allowVerificationRequest(
                PURPOSE,
                clientIpKey()
        )).thenReturn(false);

        assertError(

                "OTP_RATE_LIMITED",

                AveraException.Kind.TOO_MANY_REQUESTS,

                () -> service.verifyCustomerOtp(
                        UUID.randomUUID(),
                        "ABCDEF",
                        clientAddress
                )
        );
    }


    @Test
    void rejectsVerificationWhenRedisIsUnavailable() {

        when(repository.verifyAndConsume(
                any(),
                any(),
                anyString(),
                anyString()
        )).thenThrow(
                new DataAccessResourceFailureException(
                        "TEST_REDIS_FAILURE"
                )
        );

        assertError(

                "OTP_SERVICE_UNAVAILABLE",

                AveraException.Kind.SERVICE_UNAVAILABLE,

                () -> service.verifyCustomerOtp(
                        UUID.randomUUID(),
                        "123456",
                        clientAddress
                )
        );
    }


    private void givenChallengeCreated() {

        when(repository.issue(any(), anyString()))
                .thenReturn(OtpIssueResult.CREATED);
    }


    private String clientIpKey() {

        return lookupKeyService.ipKey(clientAddress);
    }


    private void assertError(
            String expectedCode,
            AveraException.Kind expectedKind,
            Runnable operation
    ) {

        AveraException exception = assertThrows(
                AveraException.class,
                operation::run
        );

        assertEquals(
                expectedCode,
                exception.getCode()
        );

        assertEquals(
                expectedKind,
                exception.getKind()
        );
    }
}