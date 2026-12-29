package com.avera;

import com.avera.auth.internal.otp.OtpChallenge;
import com.avera.auth.internal.otp.OtpPurpose;
import com.avera.auth.internal.otp.OtpRedisKeys;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class OtpModelTest {

    private static final OtpPurpose PURPOSE =
            OtpPurpose.CUSTOMER_LOGIN;

    private static final String MOBILE_KEY =
            "a".repeat(64);

    private static final String OTP_HASH =
            "b".repeat(64);

    private static final Instant CREATED_AT =
            Instant.parse("2026-12-30T00:00:00Z");


    @Test
    void challengeIsValidBeforeExpiration() {

        OtpChallenge challenge = createChallenge(0);

        assertFalse(
                challenge.isExpired(
                        CREATED_AT.plusSeconds(299)
                )
        );
    }


    @Test
    void challengeExpiresAtExactDeadline() {

        OtpChallenge challenge = createChallenge(0);

        assertTrue(
                challenge.isExpired(
                        CREATED_AT.plusSeconds(300)
                )
        );
    }


    @Test
    void identifiesExceededAttempts() {

        OtpChallenge challenge = createChallenge(5);

        assertTrue(challenge.hasExceededAttempts(5));
    }


    @Test
    void allowsAttemptsBelowLimit() {

        OtpChallenge challenge = createChallenge(4);

        assertFalse(challenge.hasExceededAttempts(5));
    }


    @Test
    void generatesChallengeKey() {

        UUID challengeId = UUID.randomUUID();

        String key = OtpRedisKeys.challenge(
                PURPOSE,
                challengeId
        );

        assertEquals(
                "avera:auth:otp:customer_login:challenge:"
                        + challengeId,
                key
        );
    }


    @Test
    void generatesConsistentMobileKeys() {

        assertEquals(
                "avera:auth:otp:customer_login:active:"
                        + MOBILE_KEY,

                OtpRedisKeys.activeChallenge(
                        PURPOSE,
                        MOBILE_KEY
                )
        );
    }


    @Test
    void generatesDifferentKeysForDifferentOperations() {

        String active = OtpRedisKeys.activeChallenge(
                PURPOSE,
                MOBILE_KEY
        );

        String cooldown = OtpRedisKeys.cooldown(
                PURPOSE,
                MOBILE_KEY
        );

        String failure = OtpRedisKeys.mobileFailureRate(
                PURPOSE,
                MOBILE_KEY
        );

        assertNotEquals(active, cooldown);
        assertNotEquals(active, failure);
        assertNotEquals(cooldown, failure);
    }


    @Test
    void rejectsRawMobileNumberAsLookupKey() {

        assertThrows(
                IllegalArgumentException.class,

                () -> OtpRedisKeys.activeChallenge(
                        PURPOSE,
                        "+12025550120"
                )
        );
    }


    @Test
    void rejectsNegativeFailedAttempts() {

        assertThrows(
                IllegalArgumentException.class,

                () -> createChallenge(-1)
        );
    }


    @Test
    void doesNotExposeSensitiveChallengeData() {

        OtpChallenge challenge = createChallenge(0);

        String output = challenge.toString();

        assertFalse(output.contains(challenge.mobileNumber()));
        assertFalse(output.contains(challenge.mobileKey()));
        assertFalse(output.contains(challenge.otpHash()));
        assertFalse(output.contains(
                challenge.challengeId().toString()
        ));
    }


    private OtpChallenge createChallenge(int attempts) {

        return new OtpChallenge(
                UUID.randomUUID(),
                "+12025550120",
                MOBILE_KEY,
                OTP_HASH,
                PURPOSE,
                CREATED_AT,
                CREATED_AT.plusSeconds(300),
                attempts
        );
    }
}