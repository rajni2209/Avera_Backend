package com.avera.auth.internal.otp;

import com.avera.auth.internal.config.OtpProperties;

import lombok.RequiredArgsConstructor;

import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Repository
@RequiredArgsConstructor
public class RedisOtpRepository {

    private final StringRedisTemplate redisTemplate;

    private final OtpProperties properties;


    private static final DefaultRedisScript<Long> ISSUE_SCRIPT =
            loadScript("redis/otp/issue-otp.lua");

    private static final DefaultRedisScript<Long> RATE_LIMIT_SCRIPT =
            loadScript("redis/otp/check-rate-limit.lua");

    private static final DefaultRedisScript<Long> VERIFY_SCRIPT =
            loadScript("redis/otp/verify-otp.lua");

    private static final DefaultRedisScript<Long> CANCEL_SCRIPT =
            loadScript("redis/otp/cancel-otp.lua");


    public OtpIssueResult issue(
            OtpChallenge challenge,
            String ipKey
    ) {

        Objects.requireNonNull(challenge);

        if (challenge.failedAttempts() != 0) {

            throw new IllegalArgumentException(
                    "New challenges must have zero failed attempts"
            );
        }

        OtpPurpose purpose = challenge.purpose();

        String mobileKey = challenge.mobileKey();

        List<String> keys = List.of(

                OtpRedisKeys.challenge(
                        purpose,
                        challenge.challengeId()
                ),

                OtpRedisKeys.activeChallenge(
                        purpose,
                        mobileKey
                ),

                OtpRedisKeys.cooldown(
                        purpose,
                        mobileKey
                ),

                OtpRedisKeys.mobileRequestRate(
                        purpose,
                        mobileKey
                ),

                OtpRedisKeys.ipRequestRate(
                        purpose,
                        ipKey
                ),

                OtpRedisKeys.mobileFailureRate(
                        purpose,
                        mobileKey
                )
        );


        Long result = redisTemplate.execute(

                ISSUE_SCRIPT,

                keys,

                challenge.challengeId().toString(),

                challenge.mobileNumber(),

                mobileKey,

                challenge.otpHash(),

                purpose.name(),

                String.valueOf(
                        challenge.createdAt().toEpochMilli()
                ),

                String.valueOf(
                        challenge.expiresAt().toEpochMilli()
                ),

                String.valueOf(
                        properties.validity().toMillis()
                ),

                String.valueOf(
                        properties.resendCooldown().toSeconds()
                ),

                String.valueOf(
                        properties.requestWindow().toSeconds()
                ),

                String.valueOf(
                        properties.maxRequestsPerMobile()
                ),

                String.valueOf(
                        properties.maxRequestsPerIp()
                ),

                String.valueOf(
                        properties.maxFailuresPerMobile()
                )
        );

        return mapIssueResult(result);
    }


    public OtpVerification verifyAndConsume(
            OtpPurpose purpose,
            UUID challengeId,
            String submittedOtpHash,
            String ipKey
    ) {

        Objects.requireNonNull(purpose);
        Objects.requireNonNull(challengeId);

        if (submittedOtpHash == null
                || !submittedOtpHash.matches("[0-9a-f]{64}")) {

            throw new IllegalArgumentException(
                    "Invalid submitted OTP hash"
            );
        }


        if (!allowVerificationRequest(purpose, ipKey)) {

            return OtpVerification.failure(
                    OtpVerificationResult.RATE_LIMITED
            );
        }


        Optional<OtpChallenge> challengeOptional =
                findChallenge(purpose, challengeId);

        if (challengeOptional.isEmpty()) {

            return OtpVerification.failure(
                    OtpVerificationResult.CHALLENGE_NOT_FOUND
            );
        }


        OtpChallenge challenge = challengeOptional.get();


        List<String> keys = List.of(

                OtpRedisKeys.challenge(
                        purpose,
                        challengeId
                ),

                OtpRedisKeys.activeChallenge(
                        purpose,
                        challenge.mobileKey()
                ),

                OtpRedisKeys.mobileFailureRate(
                        purpose,
                        challenge.mobileKey()
                )
        );


        Long result = redisTemplate.execute(

                VERIFY_SCRIPT,

                keys,

                challengeId.toString(),

                challenge.mobileKey(),

                challenge.mobileNumber(),

                purpose.name(),

                submittedOtpHash,

                String.valueOf(
                        properties.maxVerificationAttempts()
                ),

                String.valueOf(
                        properties.maxFailuresPerMobile()
                ),

                String.valueOf(
                        properties.verificationWindow().toSeconds()
                )
        );


        OtpVerificationResult verificationResult =
                mapVerificationResult(result);


        if (verificationResult
                == OtpVerificationResult.VERIFIED) {

            return OtpVerification.verified(
                    challenge.mobileNumber()
            );
        }


        return OtpVerification.failure(
                verificationResult
        );
    }


    public boolean cancel(OtpChallenge challenge) {

        Objects.requireNonNull(challenge);

        List<String> keys = List.of(

                OtpRedisKeys.challenge(
                        challenge.purpose(),
                        challenge.challengeId()
                ),

                OtpRedisKeys.activeChallenge(
                        challenge.purpose(),
                        challenge.mobileKey()
                )
        );

        Long result = redisTemplate.execute(

                CANCEL_SCRIPT,

                keys,

                challenge.challengeId().toString()
        );

        return switch (requireResult(result)) {

            case 1 -> true;

            case 0 -> false;

            default -> throw new IllegalStateException(
                    "Unexpected OTP cancellation result"
            );
        };
    }


    private boolean allowVerificationRequest(
            OtpPurpose purpose,
            String ipKey
    ) {

        String key = OtpRedisKeys.ipVerificationRate(
                purpose,
                ipKey
        );

        Long result = redisTemplate.execute(

                RATE_LIMIT_SCRIPT,

                List.of(key),

                String.valueOf(
                        properties.maxVerificationRequestsPerIp()
                ),

                String.valueOf(
                        properties.verificationWindow().toSeconds()
                )
        );

        return switch (requireResult(result)) {

            case 1 -> true;

            case 0 -> false;

            default -> throw new IllegalStateException(
                    "Unexpected verification rate-limit result"
            );
        };
    }


    private Optional<OtpChallenge> findChallenge(
            OtpPurpose purpose,
            UUID challengeId
    ) {

        String key = OtpRedisKeys.challenge(
                purpose,
                challengeId
        );


        Map<String, String> values = redisTemplate
                .<String, String>opsForHash()
                .entries(key);


        if (values.isEmpty()) {

            return Optional.empty();
        }


        OtpChallenge challenge = new OtpChallenge(

                UUID.fromString(
                        values.get("challengeId")
                ),

                values.get("mobileNumber"),

                values.get("mobileKey"),

                values.get("otpHash"),

                OtpPurpose.valueOf(
                        values.get("purpose")
                ),

                Instant.ofEpochMilli(
                        Long.parseLong(values.get("createdAt"))
                ),

                Instant.ofEpochMilli(
                        Long.parseLong(values.get("expiresAt"))
                ),

                Integer.parseInt(
                        values.get("failedAttempts")
                )
        );


        if (!challengeId.equals(challenge.challengeId())
                || purpose != challenge.purpose()) {

            throw new IllegalStateException(
                    "Invalid stored OTP challenge context"
            );
        }


        return Optional.of(challenge);
    }


    private static OtpIssueResult mapIssueResult(
            Long result
    ) {

        return switch (requireResult(result)) {

            case 0 -> OtpIssueResult.CREATED;

            case 1 -> OtpIssueResult.COOLDOWN;

            case 2 -> OtpIssueResult.MOBILE_RATE_LIMITED;

            case 3 -> OtpIssueResult.IP_RATE_LIMITED;

            case 4 -> OtpIssueResult.VERIFICATION_RATE_LIMITED;

            case 5 -> OtpIssueResult.EXPIRED;

            default -> throw new IllegalStateException(
                    "Unexpected OTP issue result"
            );
        };
    }


    private static OtpVerificationResult mapVerificationResult(
            Long result
    ) {

        return switch (requireResult(result)) {

            case 0 -> OtpVerificationResult.VERIFIED;

            case 1 -> OtpVerificationResult.INVALID_OTP;

            case 2 -> OtpVerificationResult.CHALLENGE_NOT_FOUND;

            case 3 -> OtpVerificationResult.EXPIRED;

            case 4 -> OtpVerificationResult.ATTEMPTS_EXCEEDED;

            case 5 -> OtpVerificationResult.SUPERSEDED;

            case 6 -> OtpVerificationResult.RATE_LIMITED;

            default -> throw new IllegalStateException(
                    "Unexpected OTP verification result"
            );
        };
    }


    private static int requireResult(Long result) {

        if (result == null) {

            throw new IllegalStateException(
                    "Redis script returned no result"
            );
        }

        return Math.toIntExact(result);
    }


    private static DefaultRedisScript<Long> loadScript(
            String path
    ) {

        DefaultRedisScript<Long> script =
                new DefaultRedisScript<>();

        script.setLocation(
                new ClassPathResource(path)
        );

        script.setResultType(Long.class);

        return script;
    }
}