package com.avera;

import com.avera.auth.internal.config.OtpProperties;

import com.avera.auth.internal.otp.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.ActiveProfiles;


import com.avera.auth.internal.sms.SmsDeliveryResult;
import com.avera.auth.internal.sms.SmsMessage;
import com.avera.auth.internal.sms.SmsSender;
import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.common.api.AveraException;

import java.net.InetAddress;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {

        "avera.auth.otp.resend-cooldown=1s",

        "avera.auth.otp.max-requests-per-mobile=2"

})
@ActiveProfiles("test")
class RedisOtpRepositoryIntegrationTest {

    private static final OtpPurpose PURPOSE =
            OtpPurpose.CUSTOMER_LOGIN;

    private static final String CORRECT_HASH =
            "a".repeat(64);

    private static final String WRONG_HASH =
            "b".repeat(64);

    private static final String MOBILE =
            "+12025550130";


    @Autowired
    private RedisOtpRepository repository;

    @Autowired
    private StringRedisTemplate redisTemplate;

    @Autowired
    private OtpProperties properties;

    @Autowired
    private OtpGenerator otpGenerator;

    @Autowired
    private OtpHashService otpHashService;

    @Autowired
    private MobileNumberNormalizer mobileNumberNormalizer;

    @Autowired
    private OtpLookupKeyService otpLookupKeyService;


    private final String mobileKey = randomLookupKey();

    private final String ipKey = randomLookupKey();

    private final Set<String> cleanupKeys = new HashSet<>();


    @AfterEach
    void cleanup() {

        if (!cleanupKeys.isEmpty()) {

            redisTemplate.delete(cleanupKeys);
        }
    }


    @Test
    void createsOtpChallenge() {

        OtpChallenge challenge = createChallenge();

        assertEquals(
                OtpIssueResult.CREATED,
                repository.issue(challenge, ipKey)
        );

        String key = challengeKey(challenge);

        assertEquals(
                CORRECT_HASH,
                redisTemplate.opsForHash()
                        .get(key, "otpHash")
        );

        Long ttl = redisTemplate.getExpire(
                key,
                TimeUnit.MILLISECONDS
        );

        assertNotNull(ttl);
        assertTrue(ttl > 0);
        assertTrue(
                ttl <= properties.validity().toMillis()
        );
    }


    @Test
    void verifiesAndConsumesCorrectOtp() {

        OtpChallenge challenge = createChallenge();

        issueSuccessfully(challenge);

        OtpVerification verification =
                verify(challenge, CORRECT_HASH);

        assertTrue(verification.isVerified());

        assertEquals(
                MOBILE,
                verification.mobileNumber()
        );

        assertFalse(
                redisTemplate.hasKey(
                        challengeKey(challenge)
                )
        );

        assertFalse(
                redisTemplate.hasKey(
                        OtpRedisKeys.activeChallenge(
                                PURPOSE,
                                mobileKey
                        )
                )
        );
    }


    @Test
    void rejectsPreviouslyConsumedOtp() {

        OtpChallenge challenge = createChallenge();

        issueSuccessfully(challenge);

        assertTrue(
                verify(challenge, CORRECT_HASH)
                        .isVerified()
        );

        assertEquals(
                OtpVerificationResult.CHALLENGE_NOT_FOUND,

                verify(challenge, CORRECT_HASH)
                        .result()
        );
    }


    @Test
    void incrementsFailedAttemptCounters() {

        OtpChallenge challenge = createChallenge();

        issueSuccessfully(challenge);

        OtpVerification result =
                verify(challenge, WRONG_HASH);

        assertEquals(
                OtpVerificationResult.INVALID_OTP,
                result.result()
        );

        assertNull(result.mobileNumber());

        assertEquals(
                "1",
                redisTemplate.opsForHash().get(
                        challengeKey(challenge),
                        "failedAttempts"
                )
        );

        assertEquals(
                "1",
                redisTemplate.opsForValue().get(
                        OtpRedisKeys.mobileFailureRate(
                                PURPOSE,
                                mobileKey
                        )
                )
        );
    }


    @Test
    void rejectsCorrectOtpAfterAttemptLimit() {

        OtpChallenge challenge = createChallenge();

        issueSuccessfully(challenge);

        for (int i = 0;
             i < properties.maxVerificationAttempts();
             i++) {

            verify(challenge, WRONG_HASH);
        }

        assertEquals(
                OtpVerificationResult.ATTEMPTS_EXCEEDED,

                verify(challenge, CORRECT_HASH)
                        .result()
        );
    }


    @Test
    void enforcesResendCooldown() {

        OtpChallenge first = createChallenge();

        OtpChallenge second = createChallenge();

        issueSuccessfully(first);

        assertEquals(
                OtpIssueResult.COOLDOWN,
                repository.issue(second, ipKey)
        );
    }


    @Test
    void supersedesPreviousChallengeAfterResend() {

        OtpChallenge first = createChallenge();

        issueSuccessfully(first);

        awaitCooldown();

        OtpChallenge second = createChallenge();

        issueSuccessfully(second);

        assertEquals(
                OtpVerificationResult.SUPERSEDED,

                verify(first, CORRECT_HASH)
                        .result()
        );

        assertTrue(
                verify(second, CORRECT_HASH)
                        .isVerified()
        );
    }


    @Test
    void enforcesMobileRequestLimit() {

        OtpChallenge first = createChallenge();

        issueSuccessfully(first);

        awaitCooldown();

        OtpChallenge second = createChallenge();

        issueSuccessfully(second);

        awaitCooldown();

        OtpChallenge third = createChallenge();

        assertEquals(
                OtpIssueResult.MOBILE_RATE_LIMITED,

                repository.issue(third, ipKey)
        );
    }


    @Test
    void preservesFailureLimitAcrossResends() {

        OtpChallenge first = createChallenge();

        issueSuccessfully(first);

        for (int i = 0;
             i < properties.maxVerificationAttempts();
             i++) {

            verify(first, WRONG_HASH);
        }


        awaitCooldown();


        OtpChallenge second = createChallenge();

        issueSuccessfully(second);

        for (int i = 0;
             i < properties.maxVerificationAttempts();
             i++) {

            verify(second, WRONG_HASH);
        }


        assertEquals(
                OtpVerificationResult.RATE_LIMITED,

                verify(second, CORRECT_HASH)
                        .result()
        );

        assertEquals(
                String.valueOf(
                        properties.maxFailuresPerMobile()
                ),

                redisTemplate.opsForValue().get(
                        OtpRedisKeys.mobileFailureRate(
                                PURPOSE,
                                mobileKey
                        )
                )
        );
    }


    @Test
    void rateLimitsUnknownChallengeVerificationRequests() {

        trackCommonKeys();

        UUID unknownChallenge = UUID.randomUUID();

        for (int i = 0;
             i < properties.maxVerificationRequestsPerIp();
             i++) {

            OtpVerification result =
                    repository.verifyAndConsume(
                            PURPOSE,
                            unknownChallenge,
                            CORRECT_HASH,
                            ipKey
                    );

            assertEquals(
                    OtpVerificationResult.CHALLENGE_NOT_FOUND,
                    result.result()
            );
        }


        OtpVerification blocked =
                repository.verifyAndConsume(
                        PURPOSE,
                        unknownChallenge,
                        CORRECT_HASH,
                        ipKey
                );

        assertEquals(
                OtpVerificationResult.RATE_LIMITED,
                blocked.result()
        );
    }


    @Test
    void cancelsActiveChallenge() {

        OtpChallenge challenge = createChallenge();

        issueSuccessfully(challenge);

        assertTrue(repository.cancel(challenge));

        assertEquals(
                OtpVerificationResult.CHALLENGE_NOT_FOUND,

                verify(challenge, CORRECT_HASH)
                        .result()
        );

        assertEquals(
                "1",
                redisTemplate.opsForValue().get(
                        OtpRedisKeys.mobileRequestRate(
                                PURPOSE,
                                mobileKey
                        )
                )
        );
    }


    @Test
    void cancellingOldChallengeDoesNotCancelNewChallenge() {

        OtpChallenge first = createChallenge();

        issueSuccessfully(first);

        awaitCooldown();

        OtpChallenge second = createChallenge();

        issueSuccessfully(second);

        assertFalse(repository.cancel(first));

        assertTrue(
                verify(second, CORRECT_HASH)
                        .isVerified()
        );
    }


    @Test
    void allowsOnlyOneConcurrentSuccessfulVerification()
            throws Exception {

        OtpChallenge challenge = createChallenge();

        issueSuccessfully(challenge);


        try (var executor =
                     Executors.newFixedThreadPool(2)) {

            CountDownLatch ready =
                    new CountDownLatch(2);

            CountDownLatch start =
                    new CountDownLatch(1);


            var first = executor.submit(() -> {

                ready.countDown();

                if (!start.await(5, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "Concurrency test start timeout"
                    );
                }

                return verify(challenge, CORRECT_HASH);
            });


            var second = executor.submit(() -> {

                ready.countDown();

                if (!start.await(5, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "Concurrency test start timeout"
                    );
                }

                return verify(challenge, CORRECT_HASH);
            });


            boolean bothReady =
                    ready.await(5, TimeUnit.SECONDS);

            start.countDown();

            assertTrue(bothReady);


            OtpVerification firstResult =
                    first.get(10, TimeUnit.SECONDS);

            OtpVerification secondResult =
                    second.get(10, TimeUnit.SECONDS);


            long successfulVerifications =
                    java.util.stream.Stream.of(
                                    firstResult,
                                    secondResult
                            )
                            .filter(OtpVerification::isVerified)
                            .count();

            assertEquals(1L, successfulVerifications);
        }
    }


    private OtpChallenge createChallenge() {

        Instant now = Instant.now();

        OtpChallenge challenge = new OtpChallenge(

                UUID.randomUUID(),

                MOBILE,

                mobileKey,

                CORRECT_HASH,

                PURPOSE,

                now,

                now.plus(properties.validity()),

                0
        );

        cleanupKeys.add(challengeKey(challenge));

        trackCommonKeys();

        return challenge;
    }


    private void trackCommonKeys() {

        cleanupKeys.add(
                OtpRedisKeys.activeChallenge(
                        PURPOSE,
                        mobileKey
                )
        );

        cleanupKeys.add(
                OtpRedisKeys.cooldown(
                        PURPOSE,
                        mobileKey
                )
        );

        cleanupKeys.add(
                OtpRedisKeys.mobileRequestRate(
                        PURPOSE,
                        mobileKey
                )
        );

        cleanupKeys.add(
                OtpRedisKeys.ipRequestRate(
                        PURPOSE,
                        ipKey
                )
        );

        cleanupKeys.add(
                OtpRedisKeys.mobileFailureRate(
                        PURPOSE,
                        mobileKey
                )
        );

        cleanupKeys.add(
                OtpRedisKeys.ipVerificationRate(
                        PURPOSE,
                        ipKey
                )
        );
    }


    private void issueSuccessfully(
            OtpChallenge challenge
    ) {

        assertEquals(
                OtpIssueResult.CREATED,
                repository.issue(challenge, ipKey)
        );
    }


    private OtpVerification verify(
            OtpChallenge challenge,
            String hash
    ) {

        return repository.verifyAndConsume(

                challenge.purpose(),

                challenge.challengeId(),

                hash,

                ipKey
        );
    }


    private String challengeKey(
            OtpChallenge challenge
    ) {

        return OtpRedisKeys.challenge(
                challenge.purpose(),
                challenge.challengeId()
        );
    }


    private void awaitCooldown() {

        String key = OtpRedisKeys.cooldown(
                PURPOSE,
                mobileKey
        );

        await()
                .atMost(Duration.ofSeconds(5))
                .until(() ->
                        !Boolean.TRUE.equals(
                                redisTemplate.hasKey(key)
                        )
                );
    }


    private static String randomLookupKey() {

        return UUID.randomUUID()
                .toString()
                .replace("-", "")
                .repeat(2);
    }

    @Test
    void generatesHashesAndVerifiesActualOtp() {

        Instant now = Instant.now();

        UUID challengeId = UUID.randomUUID();

        String otp = otpGenerator.generate();

        String otpHash = otpHashService.hash(
                PURPOSE,
                challengeId,
                otp
        );

        OtpChallenge challenge = new OtpChallenge(

                challengeId,

                MOBILE,

                mobileKey,

                otpHash,

                PURPOSE,

                now,

                now.plus(properties.validity()),

                0
        );

        cleanupKeys.add(challengeKey(challenge));

        trackCommonKeys();

        issueSuccessfully(challenge);


        String submittedHash = otpHashService.hash(

                PURPOSE,

                challengeId,

                otp
        );


        OtpVerification verification =
                repository.verifyAndConsume(

                        PURPOSE,

                        challengeId,

                        submittedHash,

                        ipKey
                );


        assertTrue(verification.isVerified());

        assertEquals(
                MOBILE,
                verification.mobileNumber()
        );

        assertFalse(
                redisTemplate.hasKey(
                        challengeKey(challenge)
                )
        );
    }


    @Test
    void completesOtpRequestAndVerificationWorkflow()
            throws Exception {

        String mobile = "+12025550141";

        InetAddress address =
                InetAddress.getByName("192.0.2.41");

        String actualMobileKey =
                otpLookupKeyService.mobileKey(mobile);

        String actualIpKey =
                otpLookupKeyService.ipKey(address);


        // Track Redis keys for cleanup.

        cleanupKeys.addAll(List.of(

                OtpRedisKeys.activeChallenge(
                        PURPOSE,
                        actualMobileKey
                ),

                OtpRedisKeys.cooldown(
                        PURPOSE,
                        actualMobileKey
                ),

                OtpRedisKeys.mobileRequestRate(
                        PURPOSE,
                        actualMobileKey
                ),

                OtpRedisKeys.mobileFailureRate(
                        PURPOSE,
                        actualMobileKey
                ),

                OtpRedisKeys.ipRequestRate(
                        PURPOSE,
                        actualIpKey
                ),

                OtpRedisKeys.ipVerificationRate(
                        PURPOSE,
                        actualIpKey
                )
        ));


        // Capture generated OTP without sending real SMS.

        AtomicReference<SmsMessage> capturedMessage =
                new AtomicReference<>();

        SmsSender testSender = message -> {

            capturedMessage.set(message);

            return SmsDeliveryResult.ACCEPTED;
        };


        // Create OTP service.

        OtpService service = new OtpService(

                mobileNumberNormalizer,

                otpGenerator,

                otpHashService,

                otpLookupKeyService,

                repository,

                testSender,

                properties,

                Clock.systemUTC()
        );


        // Request OTP.

        OtpRequestReceipt receipt =
                service.requestCustomerOtp(
                        mobile,
                        address
                );

        String challengeKey = OtpRedisKeys.challenge(
                PURPOSE,
                receipt.challengeId()
        );

        cleanupKeys.add(challengeKey);


        // Retrieve generated OTP from test sender.

        SmsMessage message = capturedMessage.get();

        assertNotNull(message);

        assertEquals(
                receipt.challengeId(),
                message.challengeId()
        );

        assertEquals(
                OtpRequestReceipt.DeliveryStatus.SUBMITTED,
                receipt.deliveryStatus()
        );

        assertTrue(
                redisTemplate.hasKey(challengeKey)
        );


        // Verify OTP.

        OtpVerification verification =
                service.verifyCustomerOtp(

                        receipt.challengeId(),

                        message.otp(),

                        address
                );

        assertTrue(verification.isVerified());

        assertEquals(
                mobile,
                verification.mobileNumber()
        );


        // Confirm challenge consumption.

        assertFalse(
                redisTemplate.hasKey(challengeKey)
        );

        assertFalse(
                redisTemplate.hasKey(
                        OtpRedisKeys.activeChallenge(
                                PURPOSE,
                                actualMobileKey
                        )
                )
        );


        // Reject OTP reuse.

        AveraException exception = assertThrows(

                AveraException.class,

                () -> service.verifyCustomerOtp(

                        receipt.challengeId(),

                        message.otp(),

                        address
                )
        );

        assertEquals(
                "OTP_INVALID_OR_EXPIRED",
                exception.getCode()
        );
    }

}