package com.avera.auth.internal.ratelimit;

import com.avera.auth.internal.config.StaffLoginRateLimitProperties;
import com.avera.common.api.AveraException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.test.context.ActiveProfiles;

import java.net.InetAddress;
import java.time.Duration;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.ArrayList;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

@SpringBootTest(properties = {

        "avera.auth.staff-login.max-attempts-per-account=3",

        "avera.auth.staff-login.account-window-seconds=60",

        "avera.auth.staff-login.max-attempts-per-ip=5",

        "avera.auth.staff-login.ip-window-seconds=60"
})
@ActiveProfiles("test")
class StaffLoginRateLimiterIntegrationTest {

    @Autowired
    private StaffLoginRateLimiter rateLimiter;

    @Autowired
    private StringRedisTemplate redisTemplate;

    private final Set<String> testKeys =
            new HashSet<>();


    @AfterEach
    void cleanup() {

        if (!testKeys.isEmpty()) {

            redisTemplate.delete(testKeys);
        }
    }


    // TEST 1: Account rate limit.

    @Test
    void rejectsAttemptsBeyondAccountLimit() {

        UUID identityId = newTestIdentity();

        for (int i = 0; i < 3; i++) {

            rateLimiter.checkAccount(
                    identityId,
                    "manager@example.test"
            );
        }

        assertRateLimited(

                () -> rateLimiter.checkAccount(
                        identityId,
                        "manager@example.test"
                )
        );
    }


    // TEST 2: Mobile and email share the same counter.

    @Test
    void sharesAccountCounterAcrossLoginIdentifiers() {

        UUID identityId = newTestIdentity();

        rateLimiter.checkAccount(
                identityId,
                "manager@example.test"
        );

        rateLimiter.checkAccount(
                identityId,
                "+12025550190"
        );

        rateLimiter.checkAccount(
                identityId,
                "manager@example.test"
        );


        assertRateLimited(

                () -> rateLimiter.checkAccount(
                        identityId,
                        "+12025550190"
                )
        );
    }


    // TEST 3: IP rate limit.

    @Test
    void rejectsAttemptsBeyondIpLimit() throws Exception {

        InetAddress address = newTestAddress();

        for (int i = 0; i < 5; i++) {

            rateLimiter.checkIp(address);
        }

        assertRateLimited(

                () -> rateLimiter.checkIp(address)
        );
    }


    // TEST 4: Independent staff accounts.

    @Test
    void maintainsIndependentAccountCounters() {

        UUID first = newTestIdentity();

        UUID second = newTestIdentity();


        for (int i = 0; i < 3; i++) {

            rateLimiter.checkAccount(
                    first,
                    "first@example.test"
            );
        }


        assertRateLimited(

                () -> rateLimiter.checkAccount(
                        first,
                        "first@example.test"
                )
        );


        assertDoesNotThrow(

                () -> rateLimiter.checkAccount(
                        second,
                        "second@example.test"
                )
        );
    }


    // TEST 5: Unknown accounts also have restrictions.

    @Test
    void rateLimitsUnknownIdentifiers() {

        String identifier =
                UUID.randomUUID()
                        + "@example.test";


        testKeys.add(

                rateLimiter.keyForAccount(
                        null,
                        identifier
                )
        );


        for (int i = 0; i < 3; i++) {

            rateLimiter.checkAccount(
                    null,
                    identifier
            );
        }


        assertRateLimited(

                () -> rateLimiter.checkAccount(
                        null,
                        identifier.toUpperCase(
                                java.util.Locale.ROOT
                        )
                )
        );
    }


    // TEST 6: Automatic counter expiration.

    @Test
    void allowsAuthenticationAfterWindowExpires() {

        UUID identityId = newTestIdentity();

        String key = rateLimiter.keyForAccount(
                identityId,
                null
        );


        for (int i = 0; i < 3; i++) {

            rateLimiter.checkAccount(
                    identityId,
                    null
            );
        }


        assertRateLimited(

                () -> rateLimiter.checkAccount(
                        identityId,
                        null
                )
        );


        Long ttl = redisTemplate.getExpire(
                key,
                TimeUnit.SECONDS
        );

        assertNotNull(ttl);
        assertTrue(ttl > 0 && ttl <= 60);


        // Shorten the TTL exclusively for this test.

        redisTemplate.expire(
                key,
                Duration.ofMillis(150)
        );


        await()
                .atMost(Duration.ofSeconds(5))
                .until(() -> Boolean.FALSE.equals(
                        redisTemplate.hasKey(key)
                ));


        assertDoesNotThrow(

                () -> rateLimiter.checkAccount(
                        identityId,
                        null
                )
        );


        assertEquals(

                "1",

                redisTemplate.opsForValue().get(key)
        );
    }


    // TEST 7: Concurrent attempts cannot bypass limits.

    @Test
    void enforcesAccountLimitDuringConcurrentRequests()
            throws Exception {

        UUID identityId = newTestIdentity();


        Callable<String> operation = () -> {

            try {

                rateLimiter.checkAccount(
                        identityId,
                        null
                );

                return "ALLOWED";

            } catch (AveraException ex) {

                return ex.getCode();
            }
        };


        var tasks = new ArrayList<Callable<String>>();

        for (int i = 0; i < 8; i++) {

            tasks.add(operation);
        }


        try (var executor =
                     Executors.newFixedThreadPool(8)) {

            var futures = executor.invokeAll(
                    tasks,
                    10,
                    TimeUnit.SECONDS
            );


            int allowed = 0;

            int restricted = 0;


            for (var future : futures) {

                String result = future.get();

                if ("ALLOWED".equals(result)) {

                    allowed++;

                } else if (
                        "STAFF_LOGIN_RATE_LIMITED"
                                .equals(result)
                ) {

                    restricted++;

                } else {

                    fail("Unexpected rate-limit result");
                }
            }


            assertEquals(3, allowed);

            assertEquals(5, restricted);
        }
    }


    // TEST 8: Redis failure must not bypass protection.

    @Test
    void rejectsAuthenticationWhenRedisIsUnavailable() {

        StringRedisTemplate unavailableRedis =
                mock(StringRedisTemplate.class);


        when(unavailableRedis.execute(

                org.mockito.ArgumentMatchers
                        .<RedisScript<Long>>any(),

                anyList(),

                anyString(),

                anyString()

        )).thenThrow(

                new DataAccessResourceFailureException(
                        "Simulated Redis outage"
                )
        );


        StaffLoginRateLimiter unavailableLimiter =
                new StaffLoginRateLimiter(

                        unavailableRedis,

                        new StaffLoginRateLimitProperties(
                                3,
                                60,
                                5,
                                60
                        ),

                        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
                );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> unavailableLimiter.checkIp(
                        InetAddress.getLoopbackAddress()
                )
        );


        assertEquals(

                "STAFF_AUTH_SERVICE_UNAVAILABLE",

                exception.getCode()
        );

        assertEquals(

                AveraException.Kind.SERVICE_UNAVAILABLE,

                exception.getKind()
        );
    }


    // -------------------------------------------------
    // Test helpers
    // -------------------------------------------------

    private UUID newTestIdentity() {

        UUID identityId = UUID.randomUUID();

        testKeys.add(

                rateLimiter.keyForAccount(
                        identityId,
                        null
                )
        );

        return identityId;
    }


    private InetAddress newTestAddress()
            throws Exception {

        int random = UUID.randomUUID().hashCode();

        InetAddress address = InetAddress.getByAddress(

                new byte[] {

                        127,

                        (byte) (random >>> 16),

                        (byte) (random >>> 8),

                        (byte) random
                }
        );


        testKeys.add(
                rateLimiter.keyForIp(address)
        );

        return address;
    }


    private void assertRateLimited(Runnable operation) {

        AveraException exception = assertThrows(

                AveraException.class,

                operation::run
        );

        assertEquals(

                "STAFF_LOGIN_RATE_LIMITED",

                exception.getCode()
        );

        assertEquals(

                AveraException.Kind.TOO_MANY_REQUESTS,

                exception.getKind()
        );
    }
}