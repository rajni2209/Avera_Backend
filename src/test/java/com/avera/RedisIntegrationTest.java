package com.avera;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.ActiveProfiles;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
class RedisIntegrationTest {

    @Autowired
    private StringRedisTemplate redisTemplate;


    @Test
    void storesAndRetrievesValue() {

        String key = "avera:test:redis:" + UUID.randomUUID();

        try {

            redisTemplate.opsForValue().set(
                    key,
                    "AVERA_TEST",
                    Duration.ofSeconds(30)
            );

            String value = redisTemplate
                    .opsForValue()
                    .get(key);

            assertEquals("AVERA_TEST", value);

        } finally {

            redisTemplate.delete(key);
        }
    }


    @Test
    void storesKeyWithExpiration() {

        String key = "avera:test:redis:" + UUID.randomUUID();

        try {

            redisTemplate.opsForValue().set(
                    key,
                    "EXPIRING_VALUE",
                    Duration.ofSeconds(30)
            );

            Long ttl = redisTemplate.getExpire(
                    key,
                    TimeUnit.MILLISECONDS
            );

            assertNotNull(ttl);
            assertTrue(ttl > 0);
            assertTrue(ttl <= 30_000);

        } finally {

            redisTemplate.delete(key);
        }
    }


    @Test
    void automaticallyExpiresKey() {

        String key = "avera:test:redis:" + UUID.randomUUID();

        try {

            redisTemplate.opsForValue().set(
                    key,
                    "TEMPORARY_VALUE",
                    Duration.ofSeconds(1)
            );

            await()
                    .atMost(Duration.ofSeconds(5))
                    .untilAsserted(() ->
                            assertNull(
                                    redisTemplate
                                            .opsForValue()
                                            .get(key)
                            )
                    );

        } finally {

            redisTemplate.delete(key);
        }
    }


    @Test
    void incrementsCounterAtomically() {

        String key = "avera:test:counter:" + UUID.randomUUID();

        try {

            redisTemplate.opsForValue().set(
                    key,
                    "0",
                    Duration.ofSeconds(30)
            );

            Long first = redisTemplate
                    .opsForValue()
                    .increment(key);

            Long second = redisTemplate
                    .opsForValue()
                    .increment(key);

            assertEquals(1L, first);
            assertEquals(2L, second);

        } finally {

            redisTemplate.delete(key);
        }
    }
}