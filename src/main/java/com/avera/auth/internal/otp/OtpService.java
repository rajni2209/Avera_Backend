package com.avera.auth.internal.otp;

import com.avera.auth.internal.config.OtpProperties;
import com.avera.auth.internal.sms.SmsDeliveryResult;
import com.avera.auth.internal.sms.SmsMessage;
import com.avera.auth.internal.sms.SmsSender;
import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.common.api.AveraException;

import lombok.extern.slf4j.Slf4j;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

@Slf4j
@Service
public class OtpService {

    private static final OtpPurpose PURPOSE =
            OtpPurpose.CUSTOMER_LOGIN;

    private final MobileNumberNormalizer mobileNumberNormalizer;

    private final OtpGenerator otpGenerator;

    private final OtpHashService otpHashService;

    private final OtpLookupKeyService otpLookupKeyService;

    private final RedisOtpRepository redisOtpRepository;

    private final SmsSender smsSender;

    private final OtpProperties properties;

    private final Clock clock;


    public OtpService(
            MobileNumberNormalizer mobileNumberNormalizer,
            OtpGenerator otpGenerator,
            OtpHashService otpHashService,
            OtpLookupKeyService otpLookupKeyService,
            RedisOtpRepository redisOtpRepository,
            SmsSender smsSender,
            OtpProperties properties,
            @Qualifier("otpClock") Clock clock
    ) {

        this.mobileNumberNormalizer = mobileNumberNormalizer;
        this.otpGenerator = otpGenerator;
        this.otpHashService = otpHashService;
        this.otpLookupKeyService = otpLookupKeyService;
        this.redisOtpRepository = redisOtpRepository;
        this.smsSender = smsSender;
        this.properties = properties;
        this.clock = clock;
    }


    public OtpRequestReceipt requestCustomerOtp(
            String rawMobileNumber,
            InetAddress clientAddress
    ) {

        // 1. Normalize customer mobile number.

        String mobileNumber =
                mobileNumberNormalizer.normalize(
                        rawMobileNumber
                );


        // 2. Generate opaque lookup identifiers.

        String mobileKey =
                otpLookupKeyService.mobileKey(mobileNumber);

        String ipKey =
                otpLookupKeyService.ipKey(clientAddress);


        // 3. Generate challenge ID and OTP.

        UUID challengeId = UUID.randomUUID();

        String otp = otpGenerator.generate();


        // 4. Generate challenge-specific HMAC.

        String otpHash = otpHashService.hash(

                PURPOSE,
                challengeId,
                otp
        );


        // 5. Calculate creation and expiry timestamps.

        Instant now = clock.instant();

        Instant expiresAt = now.plus(
                properties.validity()
        );


        // 6. Construct the Redis challenge.

        OtpChallenge challenge = new OtpChallenge(

                challengeId,
                mobileNumber,
                mobileKey,
                otpHash,
                PURPOSE,
                now,
                expiresAt,
                0
        );


        // 7. Store challenge and enforce rate limits.

        OtpIssueResult issueResult =
                executeRedisOperation(
                        () -> redisOtpRepository.issue(
                                challenge,
                                ipKey
                        )
                );


        // 8. Handle challenge issuance outcome.

        return switch (issueResult) {

            case CREATED ->
                    submitSms(challenge, otp);

            case COOLDOWN ->
                    throw new AveraException(

                            AveraException.Kind.TOO_MANY_REQUESTS,

                            "OTP_RESEND_COOLDOWN",

                            "Please wait before requesting another OTP."
                    );

            case MOBILE_RATE_LIMITED,
                 IP_RATE_LIMITED,
                 VERIFICATION_RATE_LIMITED ->

                    throw rateLimited();

            case EXPIRED ->
                    throw new AveraException(

                            AveraException.Kind.SERVICE_UNAVAILABLE,

                            "OTP_REQUEST_EXPIRED",

                            "Unable to issue OTP. Please try again."
                    );
        };
    }


    public OtpVerification verifyCustomerOtp(
            UUID challengeId,
            String submittedOtp,
            InetAddress clientAddress
    ) {

        String ipKey =
                otpLookupKeyService.ipKey(clientAddress);


        // 1. Count and reject malformed verification requests.

        if (challengeId == null
                || !otpHashService.isValidFormat(submittedOtp)) {

            boolean allowed = executeRedisOperation(
                    () -> redisOtpRepository
                            .allowVerificationRequest(
                                    PURPOSE,
                                    ipKey
                            )
            );

            if (!allowed) {

                throw rateLimited();
            }

            throw invalidOtp();
        }


        // 2. Calculate submitted OTP HMAC.

        String submittedHash = otpHashService.hash(

                PURPOSE,
                challengeId,
                submittedOtp
        );


        // 3. Atomically verify and consume the challenge.

        OtpVerification verification =
                executeRedisOperation(
                        () -> redisOtpRepository.verifyAndConsume(

                                PURPOSE,
                                challengeId,
                                submittedHash,
                                ipKey
                        )
                );


        // 4. Interpret verification result.

        return switch (verification.result()) {

            case VERIFIED ->
                    verification;

            case INVALID_OTP,
                 CHALLENGE_NOT_FOUND,
                 EXPIRED,
                 SUPERSEDED ->

                    throw invalidOtp();

            case ATTEMPTS_EXCEEDED,
                 RATE_LIMITED ->

                    throw rateLimited();
        };
    }


    private OtpRequestReceipt submitSms(
            OtpChallenge challenge,
            String otp
    ) {

        SmsMessage message = new SmsMessage(

                challenge.challengeId(),
                challenge.mobileNumber(),
                otp,
                challenge.purpose(),
                challenge.expiresAt()
        );

        SmsDeliveryResult deliveryResult;

        try {

            deliveryResult = Objects.requireNonNull(
                    smsSender.send(message)
            );

        } catch (RuntimeException ex) {

            log.error(
                    "SMS submission outcome unknown: exceptionType={}",
                    ex.getClass().getSimpleName()
            );

            deliveryResult = SmsDeliveryResult.UNKNOWN;
        }


        return switch (deliveryResult) {

            case ACCEPTED ->
                    createReceipt(
                            challenge,
                            OtpRequestReceipt.DeliveryStatus.SUBMITTED
                    );

            case SIMULATED ->
                    createReceipt(
                            challenge,
                            OtpRequestReceipt.DeliveryStatus.SIMULATED
                    );

            case UNKNOWN ->
                    createReceipt(
                            challenge,
                            OtpRequestReceipt.DeliveryStatus.UNCERTAIN
                    );

            case REJECTED, DISABLED -> {

                executeRedisOperation(
                        () -> redisOtpRepository.cancel(challenge)
                );

                throw new AveraException(

                        AveraException.Kind.SERVICE_UNAVAILABLE,

                        "OTP_DELIVERY_UNAVAILABLE",

                        "OTP delivery is temporarily unavailable."
                );
            }
        };
    }


    private OtpRequestReceipt createReceipt(
            OtpChallenge challenge,
            OtpRequestReceipt.DeliveryStatus deliveryStatus
    ) {

        return new OtpRequestReceipt(

                challenge.challengeId(),

                challenge.expiresAt(),

                properties.resendCooldown().toSeconds(),

                deliveryStatus
        );
    }


    private <T> T executeRedisOperation(
            Supplier<T> operation
    ) {

        try {

            return operation.get();

        } catch (DataAccessException ex) {

            log.error(
                    "OTP storage operation failed: exceptionType={}",
                    ex.getClass().getSimpleName()
            );

            throw new AveraException(

                    AveraException.Kind.SERVICE_UNAVAILABLE,

                    "OTP_SERVICE_UNAVAILABLE",

                    "Authentication is temporarily unavailable. "
                            + "Please try again."
            );
        }
    }


    private static AveraException invalidOtp() {

        return new AveraException(

                AveraException.Kind.BAD_REQUEST,

                "OTP_INVALID_OR_EXPIRED",

                "The OTP is invalid or has expired."
        );
    }


    private static AveraException rateLimited() {

        return new AveraException(

                AveraException.Kind.TOO_MANY_REQUESTS,

                "OTP_RATE_LIMITED",

                "Too many OTP requests or attempts. "
                        + "Please try again later."
        );
    }
}