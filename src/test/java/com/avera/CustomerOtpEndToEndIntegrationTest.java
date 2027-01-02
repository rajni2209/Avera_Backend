package com.avera;

import com.avera.auth.internal.otp.OtpLookupKeyService;
import com.avera.auth.internal.otp.OtpPurpose;
import com.avera.auth.internal.otp.OtpRedisKeys;

import com.avera.auth.internal.sms.SmsDeliveryResult;
import com.avera.auth.internal.sms.SmsMessage;
import com.avera.auth.internal.sms.SmsSender;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import tools.jackson.databind.json.JsonMapper;
import static org.hamcrest.Matchers.containsString;

import java.net.InetAddress;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {

        "avera.auth.otp.http-enabled=true",

        "avera.auth.sms.mode=DISABLED",

        "avera.auth.otp.length=6",

        "avera.auth.otp.resend-cooldown=60s",

        "avera.auth.otp.max-verification-attempts=5",

        "avera.auth.otp.max-failures-per-mobile=10"

})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Execution(ExecutionMode.SAME_THREAD)
class CustomerOtpEndToEndIntegrationTest {

    private static final String REQUEST_URL =
            "/api/v1/auth/customer/otp/request";

    private static final String VERIFY_URL =
            "/api/v1/auth/customer/otp/verify";

    private static final String MOBILE =
            "+12025550185";

    private static final String CLIENT_IP =
            "127.0.0.83";

    private static final OtpPurpose PURPOSE =
            OtpPurpose.CUSTOMER_LOGIN;


    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtDecoder jwtDecoder;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private StringRedisTemplate redisTemplate;

    @Autowired
    private OtpLookupKeyService lookupKeyService;

    @MockitoBean
    private SmsSender smsSender;


    private final AtomicReference<SmsMessage> latestMessage =
            new AtomicReference<>();

    private final Set<UUID> challengeIds =
            ConcurrentHashMap.newKeySet();


    private String mobileKey;

    private String ipKey;

    private boolean testDatabaseConfirmed;


    @BeforeEach
    void setUp() throws Exception {

        String database = jdbcTemplate.queryForObject(
                "SELECT current_database()",
                String.class
        );

        assertEquals("avera_test", database);

        testDatabaseConfirmed = true;

        mobileKey = lookupKeyService.mobileKey(MOBILE);

        ipKey = lookupKeyService.ipKey(
                InetAddress.getByName(CLIENT_IP)
        );

        cleanup();


        when(smsSender.send(any(SmsMessage.class)))
                .thenAnswer(invocation -> {

                    SmsMessage message =
                            invocation.getArgument(0);

                    latestMessage.set(message);

                    challengeIds.add(
                            message.challengeId()
                    );

                    return SmsDeliveryResult.ACCEPTED;
                });
    }


    // TEST 1: New customer registration

    @Test
    void registersNewCustomerThroughOtpApi()
            throws Exception {

        SmsMessage message = requestOtp();

        verifyOtp(
                message.challengeId(),
                message.otp()
        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("OTP_VERIFIED"))

                .andExpect(jsonPath("$.newCustomer")
                        .value(true))

                .andExpect(jsonPath("$.profileCompleted")
                        .value(false))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(true))

                .andExpect(jsonPath("$.sessionId")
                        .isNotEmpty())

                .andExpect(jsonPath("$.accessToken")
                        .isNotEmpty())

                .andExpect(jsonPath("$.refreshToken")
                        .isNotEmpty())

                .andExpect(jsonPath("$.tokenType")
                        .value("Bearer"))

                .andExpect(jsonPath("$.expiresIn")
                        .value(900))

                .andExpect(jsonPath("$.idleExpiresAt")
                        .isNotEmpty())

                .andExpect(jsonPath("$.absoluteExpiresAt")
                        .isNotEmpty())

                .andExpect(result ->
                        assertNull(
                                result.getRequest()
                                        .getSession(false)
                        )
                );

        assertAccountCounts(1, 1, 1);

        Integer activeSessions =
                jdbcTemplate.queryForObject("""
                    SELECT COUNT(*)
                    FROM auth_sessions
                    WHERE identity_id = ?
                      AND status = 'ACTIVE'
                    """,
                        Integer.class,
                        findIdentityId()
                );

        assertEquals(1, activeSessions);
    }


    // TEST 2: Existing customer login

    @Test
    void existingCustomerDoesNotCreateDuplicateRecords()
            throws Exception {

        SmsMessage first = requestOtp();

        verifyOtp(
                first.challengeId(),
                first.otp()
        ).andExpect(status().isOk());


        UUID originalIdentityId = findIdentityId();


        removeCooldownForTest();


        SmsMessage second = requestOtp();

        verifyOtp(
                second.challengeId(),
                second.otp()
        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.newCustomer")
                        .value(false));


        assertEquals(
                originalIdentityId,
                findIdentityId()
        );

        assertAccountCounts(1, 1, 1);
    }


    // TEST 3: OTP replay prevention

    @Test
    void rejectsPreviouslyConsumedOtp()
            throws Exception {

        SmsMessage message = requestOtp();


        verifyOtp(
                message.challengeId(),
                message.otp()
        ).andExpect(status().isOk());


        verifyOtp(
                message.challengeId(),
                message.otp()
        )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("OTP_INVALID_OR_EXPIRED"));


        assertAccountCounts(1, 1, 1);

        assertFalse(
                redisTemplate.hasKey(
                        challengeKey(message.challengeId())
                )
        );
    }


    // TEST 4: Incorrect OTP attempt limit

    @Test
    void blocksCorrectOtpAfterFiveIncorrectAttempts()
            throws Exception {

        SmsMessage message = requestOtp();

        String wrongOtp = differentOtp(message.otp());


        for (int i = 0; i < 4; i++) {

            verifyOtp(
                    message.challengeId(),
                    wrongOtp
            )

                    .andExpect(status().isBadRequest())

                    .andExpect(jsonPath("$.code")
                            .value("OTP_INVALID_OR_EXPIRED"));
        }


        verifyOtp(
                message.challengeId(),
                wrongOtp
        )

                .andExpect(status().isTooManyRequests())

                .andExpect(jsonPath("$.code")
                        .value("OTP_RATE_LIMITED"));


        verifyOtp(
                message.challengeId(),
                message.otp()
        )

                .andExpect(status().isTooManyRequests())

                .andExpect(jsonPath("$.code")
                        .value("OTP_RATE_LIMITED"));


        assertAccountCounts(0, 0, 0);
    }


    // TEST 5: OTP expiration

    @Test
    void rejectsExpiredOtp()
            throws Exception {

        SmsMessage message = requestOtp();

        String key = challengeKey(
                message.challengeId()
        );


        // Shorten TTL only for this test.

        assertTrue(
                redisTemplate.expire(
                        key,
                        Duration.ofMillis(100)
                )
        );


        await()

                .atMost(Duration.ofSeconds(5))

                .until(() ->

                        !Boolean.TRUE.equals(
                                redisTemplate.hasKey(key)
                        )
                );


        verifyOtp(
                message.challengeId(),
                message.otp()
        )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("OTP_INVALID_OR_EXPIRED"));


        assertAccountCounts(0, 0, 0);
    }


    // TEST 6: Superseded OTP

    @Test
    void rejectsOldOtpAfterResend()
            throws Exception {

        SmsMessage first = requestOtp();

        removeCooldownForTest();

        SmsMessage second = requestOtp();


        assertNotEquals(

                first.challengeId(),

                second.challengeId()
        );


        verifyOtp(
                first.challengeId(),
                first.otp()
        )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("OTP_INVALID_OR_EXPIRED"));


        verifyOtp(
                second.challengeId(),
                second.otp()
        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.newCustomer")
                        .value(true));


        assertAccountCounts(1, 1, 1);
    }


    // TEST 7: Concurrent OTP issuance

    @Test
    void allowsOnlyOneConcurrentOtpRequest()
            throws Exception {

        List<Integer> statuses = executeConcurrently(
                () -> performOtpRequest()
                        .andReturn()
                        .getResponse()
                        .getStatus()
        );


        assertEquals(
                List.of(202, 429),
                statuses
        );


        verify(smsSender, times(1))
                .send(any(SmsMessage.class));


        assertEquals(1, challengeIds.size());

        assertAccountCounts(0, 0, 0);
    }


    // TEST 8: Concurrent OTP verification

    @Test
    void allowsOnlyOneConcurrentSuccessfulVerification()
            throws Exception {

        SmsMessage message = requestOtp();


        List<Integer> statuses = executeConcurrently(
                () -> verifyOtp(
                        message.challengeId(),
                        message.otp()
                )
                        .andReturn()
                        .getResponse()
                        .getStatus()
        );


        assertEquals(
                List.of(200, 400),
                statuses
        );


        assertAccountCounts(1, 1, 1);


        assertFalse(
                redisTemplate.hasKey(
                        challengeKey(message.challengeId())
                )
        );
    }


    // TEST 9: Disabled account

    @Test
    void rejectsDisabledCustomerEvenWithCorrectOtp()
            throws Exception {

        SmsMessage first = requestOtp();

        verifyOtp(
                first.challengeId(),
                first.otp()
        ).andExpect(status().isOk());


        jdbcTemplate.update("""
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE identity_type = 'CUSTOMER'
                  AND mobile_number = ?
                """, MOBILE);


        removeCooldownForTest();


        SmsMessage second = requestOtp();

        verifyOtp(
                second.challengeId(),
                second.otp()
        )

                .andExpect(status().isForbidden())

                .andExpect(jsonPath("$.code")
                        .value("CUSTOMER_ACCOUNT_UNAVAILABLE"));


        assertAccountCounts(1, 1, 1);


        // OTP was consumed before account status validation.

        assertFalse(
                redisTemplate.hasKey(
                        challengeKey(second.challengeId())
                )
        );
    }


    // TEST 10: Malformed OTP rate limiting

    @Test
    void countsMalformedOtpAgainstIpRateLimit()
            throws Exception {

        SmsMessage message = requestOtp();


        verifyOtp(
                message.challengeId(),
                "ABCDEF"
        )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("OTP_INVALID_OR_EXPIRED"));


        String verificationRateKey =
                OtpRedisKeys.ipVerificationRate(
                        PURPOSE,
                        ipKey
                );


        assertEquals(

                "1",

                redisTemplate.opsForValue()
                        .get(verificationRateKey)
        );


        // A malformed OTP must not authenticate the customer.

        assertAccountCounts(0, 0, 0);


        // The original correct OTP remains usable.

        verifyOtp(
                message.challengeId(),
                message.otp()
        ).andExpect(status().isOk());


        assertEquals(

                "2",

                redisTemplate.opsForValue()
                        .get(verificationRateKey)
        );


        assertAccountCounts(1, 1, 1);
    }


    // TEST 11: Non-local client restriction

    @Test
    void rejectsNonLoopbackClient()
            throws Exception {

        mockMvc.perform(

                        post(REQUEST_URL)

                                .with(request -> {

                                    request.setRemoteAddr(
                                            "192.0.2.83"
                                    );

                                    return request;
                                })

                                .header(
                                        "X-Forwarded-For",
                                        "127.0.0.1"
                                )

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "%s"
                                        }
                                        """.formatted(MOBILE))
                )

                .andExpect(status().isForbidden())

                .andExpect(jsonPath("$.code")
                        .value("LOCAL_AUTH_ACCESS_REQUIRED"));


        verifyNoInteractions(smsSender);

        assertAccountCounts(0, 0, 0);
    }


    // -------------------------------------------------
    // HTTP request helpers
    // -------------------------------------------------

    private ResultActions performOtpRequest()
            throws Exception {

        return mockMvc.perform(

                post(REQUEST_URL)

                        .with(request -> {

                            request.setRemoteAddr(CLIENT_IP);

                            return request;
                        })

                        .contentType(
                                MediaType.APPLICATION_JSON
                        )

                        .content("""
                                {
                                    "mobileNumber": "%s"
                                }
                                """.formatted(MOBILE))
        );
    }


    private SmsMessage requestOtp()
            throws Exception {

        latestMessage.set(null);


        ResultActions response = performOtpRequest()

                .andExpect(status().isAccepted())

                .andExpect(jsonPath("$.deliveryStatus")
                        .value("SUBMITTED"))

                .andExpect(jsonPath("$.otp")
                        .doesNotExist())

                .andExpect(jsonPath("$.otpHash")
                        .doesNotExist());


        SmsMessage message = latestMessage.get();

        assertNotNull(message);


        response.andExpect(

                jsonPath("$.challengeId")
                        .value(
                                message.challengeId().toString()
                        )
        );


        return message;
    }


    private ResultActions verifyOtp(

            UUID challengeId,

            String otp

    ) throws Exception {

        ResultActions actions = mockMvc.perform(

                post(VERIFY_URL)

                        .with(request -> {

                            request.setRemoteAddr(CLIENT_IP);

                            return request;
                        })

                        .contentType(
                                MediaType.APPLICATION_JSON
                        )

                        .content("""
                            {
                                "challengeId": "%s",
                                "otp": "%s"
                            }
                            """.formatted(
                                challengeId,
                                otp
                        ))
        );


        MvcResult result = actions.andReturn();

        int status = result.getResponse().getStatus();


        if (status == 200) {

            actions

                    .andExpect(jsonPath("$.status")
                            .value("OTP_VERIFIED"))

                    .andExpect(jsonPath("$.sessionIssued")
                            .value(true))

                    .andExpect(jsonPath("$.sessionId")
                            .isNotEmpty())

                    .andExpect(jsonPath("$.accessToken")
                            .isNotEmpty())

                    .andExpect(jsonPath("$.refreshToken")
                            .isNotEmpty())

                    .andExpect(jsonPath("$.tokenType")
                            .value("Bearer"))

                    .andExpect(jsonPath("$.expiresIn")
                            .value(900))

                    .andExpect(jsonPath("$.idleExpiresAt")
                            .isNotEmpty())

                    .andExpect(jsonPath("$.absoluteExpiresAt")
                            .isNotEmpty())

                    .andExpect(header().string(
                            "Cache-Control",
                            containsString("no-store")
                    ));


            var response = JsonMapper.builder()
                    .build()
                    .readTree(
                            result.getResponse()
                                    .getContentAsString()
                    );


            String accessToken =
                    response.get("accessToken").asText();

            String refreshToken =
                    response.get("refreshToken").asText();

            String sessionId =
                    response.get("sessionId").asText();


            assertFalse(accessToken.isBlank());

            assertTrue(
                    refreshToken.startsWith("avrt_")
            );

            assertEquals(48, refreshToken.length());


            assertEquals(

                    sessionId,

                    UUID.fromString(sessionId).toString()
            );


            Jwt decoded = jwtDecoder.decode(accessToken);


            assertEquals(

                    "CUSTOMER",

                    decoded.getClaimAsString("identity_type")
            );


            assertEquals(

                    "access",

                    decoded.getClaimAsString("token_use")
            );


            assertEquals(

                    "avera-test",

                    decoded.getClaimAsString("iss")
            );


            assertEquals(

                    List.of("avera-api-test"),

                    decoded.getAudience()
            );


            assertEquals(

                    findIdentityId().toString(),

                    decoded.getSubject()
            );


            assertEquals(

                    sessionId,

                    decoded.getClaimAsString("sid")
            );


            assertNotNull(decoded.getId());


            assertEquals(

                    decoded.getId(),

                    UUID.fromString(decoded.getId()).toString()
            );


            assertNull(
                    result.getRequest().getSession(false)
            );

        } else if (status >= 400) {

            actions

                    .andExpect(jsonPath("$.accessToken")
                            .doesNotExist())

                    .andExpect(jsonPath("$.refreshToken")
                            .doesNotExist())

                    .andExpect(jsonPath("$.sessionId")
                            .doesNotExist());
        }


        return actions;
    }


    // -------------------------------------------------
    // Concurrency helper
    // -------------------------------------------------

    private List<Integer> executeConcurrently(
            Callable<Integer> operation
    ) throws Exception {

        try (var executor =
                     Executors.newFixedThreadPool(2)) {

            CountDownLatch ready =
                    new CountDownLatch(2);

            CountDownLatch start =
                    new CountDownLatch(1);


            Callable<Integer> task = () -> {

                ready.countDown();

                if (!start.await(10, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "Concurrent test start timeout"
                    );
                }

                return operation.call();
            };


            var first = executor.submit(task);

            var second = executor.submit(task);


            boolean bothReady =
                    ready.await(10, TimeUnit.SECONDS);

            start.countDown();

            assertTrue(bothReady);


            int firstStatus =
                    first.get(20, TimeUnit.SECONDS);

            int secondStatus =
                    second.get(20, TimeUnit.SECONDS);


            return java.util.stream.Stream.of(

                            firstStatus,

                            secondStatus
                    )
                    .sorted()
                    .toList();
        }
    }


    // -------------------------------------------------
    // PostgreSQL assertion helpers
    // -------------------------------------------------

    private UUID findIdentityId() {

        return jdbcTemplate.queryForObject("""
                SELECT id
                FROM auth_identities
                WHERE identity_type = 'CUSTOMER'
                  AND mobile_number = ?
                """,

                UUID.class,

                MOBILE
        );
    }


    private void assertAccountCounts(

            int expectedIdentities,

            int expectedRoles,

            int expectedProfiles

    ) {

        Integer identities =
                jdbcTemplate.queryForObject("""
                        SELECT COUNT(*)
                        FROM auth_identities
                        WHERE identity_type = 'CUSTOMER'
                          AND mobile_number = ?
                        """,

                        Integer.class,

                        MOBILE
                );


        Integer roles =
                jdbcTemplate.queryForObject("""
                        SELECT COUNT(*)
                        FROM auth_identity_roles ir
                        JOIN auth_identities ai
                            ON ai.id = ir.identity_id
                        JOIN auth_roles r
                            ON r.id = ir.role_id
                        WHERE ai.identity_type = 'CUSTOMER'
                          AND ai.mobile_number = ?
                          AND r.code = 'CUSTOMER'
                        """,

                        Integer.class,

                        MOBILE
                );


        Integer profiles =
                jdbcTemplate.queryForObject("""
                        SELECT COUNT(*)
                        FROM customer_profiles cp
                        JOIN auth_identities ai
                            ON ai.id = cp.identity_id
                        WHERE ai.identity_type = 'CUSTOMER'
                          AND ai.mobile_number = ?
                        """,

                        Integer.class,

                        MOBILE
                );


        assertEquals(
                expectedIdentities,
                identities
        );

        assertEquals(
                expectedRoles,
                roles
        );

        assertEquals(
                expectedProfiles,
                profiles
        );
    }


    // -------------------------------------------------
    // OTP and Redis helpers
    // -------------------------------------------------

    private String challengeKey(UUID challengeId) {

        return OtpRedisKeys.challenge(

                PURPOSE,

                challengeId
        );
    }


    private String differentOtp(String actualOtp) {

        char replacement =
                actualOtp.charAt(0) == '0'
                        ? '1'
                        : '0';

        return replacement + actualOtp.substring(1);
    }


    private void removeCooldownForTest() {

        redisTemplate.delete(

                OtpRedisKeys.cooldown(

                        PURPOSE,

                        mobileKey
                )
        );
    }


    // -------------------------------------------------
    // Test data cleanup
    // -------------------------------------------------

    @AfterEach
    void cleanup() {

        if (!testDatabaseConfirmed) {

            return;
        }


        if (mobileKey != null && ipKey != null) {

            Set<String> keys = new HashSet<>();


            String activeKey =
                    OtpRedisKeys.activeChallenge(

                            PURPOSE,

                            mobileKey
                    );


            String activeChallengeId =
                    redisTemplate.opsForValue()
                            .get(activeKey);


            if (activeChallengeId != null) {

                keys.add(
                        challengeKey(
                                UUID.fromString(activeChallengeId)
                        )
                );
            }


            keys.add(activeKey);

            keys.add(
                    OtpRedisKeys.cooldown(
                            PURPOSE,
                            mobileKey
                    )
            );

            keys.add(
                    OtpRedisKeys.mobileRequestRate(
                            PURPOSE,
                            mobileKey
                    )
            );

            keys.add(
                    OtpRedisKeys.mobileFailureRate(
                            PURPOSE,
                            mobileKey
                    )
            );

            keys.add(
                    OtpRedisKeys.ipRequestRate(
                            PURPOSE,
                            ipKey
                    )
            );

            keys.add(
                    OtpRedisKeys.ipVerificationRate(
                            PURPOSE,
                            ipKey
                    )
            );


            for (UUID challengeId : challengeIds) {

                keys.add(
                        challengeKey(challengeId)
                );
            }


            redisTemplate.delete(keys);

            challengeIds.clear();

            latestMessage.set(null);
        }

        jdbcTemplate.update("""
        DELETE FROM auth_refresh_tokens
        WHERE session_id IN (
            SELECT s.id
            FROM auth_sessions s
            JOIN auth_identities ai
                ON ai.id = s.identity_id
            WHERE ai.identity_type = 'CUSTOMER'
              AND ai.mobile_number = ?
        )
        """, MOBILE);


        jdbcTemplate.update("""
        DELETE FROM auth_session_selection_challenges
        WHERE identity_id IN (
            SELECT id
            FROM auth_identities
            WHERE identity_type = 'CUSTOMER'
              AND mobile_number = ?
        )
        """, MOBILE);


        jdbcTemplate.update("""
        DELETE FROM auth_sessions
        WHERE identity_id IN (
            SELECT id
            FROM auth_identities
            WHERE identity_type = 'CUSTOMER'
              AND mobile_number = ?
        )
        """, MOBILE);

        jdbcTemplate.update("""
                DELETE FROM customer_profiles
                WHERE identity_id IN (
                    SELECT id
                    FROM auth_identities
                    WHERE identity_type = 'CUSTOMER'
                      AND mobile_number = ?
                )
                """, MOBILE);


        jdbcTemplate.update("""
                DELETE FROM auth_identity_roles
                WHERE identity_id IN (
                    SELECT id
                    FROM auth_identities
                    WHERE identity_type = 'CUSTOMER'
                      AND mobile_number = ?
                )
                """, MOBILE);


        jdbcTemplate.update("""
                DELETE FROM auth_identities
                WHERE identity_type = 'CUSTOMER'
                  AND mobile_number = ?
                """, MOBILE);
    }
}
