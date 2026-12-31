package com.avera.auth.internal.ratelimit;

import com.avera.auth.internal.config.StaffLoginRateLimitProperties;
import com.avera.common.api.AveraException;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

@Service
public class StaffLoginRateLimiter {

    private static final String KEY_PREFIX =
            "avera:auth:staff-login:v1:";

    private static final String HMAC_ALGORITHM =
            "HmacSHA256";

    private static final DefaultRedisScript<Long> RESERVE_SCRIPT =
            createScript();

    private final StringRedisTemplate redisTemplate;

    private final StaffLoginRateLimitProperties properties;

    private final SecretKeySpec secretKey;


    public StaffLoginRateLimiter(

            StringRedisTemplate redisTemplate,

            StaffLoginRateLimitProperties properties,

            @Value("${avera.auth.otp.hmac-key}")
            String base64Key
    ) {

        this.redisTemplate = redisTemplate;
        this.properties = properties;

        byte[] key = Base64.getDecoder()
                .decode(base64Key);

        if (key.length < 32) {

            throw new IllegalStateException(
                    "Authentication HMAC key is too short"
            );
        }

        this.secretKey = new SecretKeySpec(
                key,
                HMAC_ALGORITHM
        );
    }


    public void checkIp(InetAddress clientAddress) {

        if (clientAddress == null) {

            throw new AveraException(
                    AveraException.Kind.BAD_REQUEST,
                    "CLIENT_ADDRESS_REQUIRED",
                    "Client address is required."
            );
        }

        reserve(

                keyForIp(clientAddress),

                properties.maxAttemptsPerIp(),

                properties.ipWindowSeconds()
        );
    }


    public void checkAccount(
            UUID identityId,
            String identifier
    ) {

        reserve(

                keyForAccount(identityId, identifier),

                properties.maxAttemptsPerAccount(),

                properties.accountWindowSeconds()
        );
    }


    String keyForIp(InetAddress address) {

        String addressHex = HexFormat.of()
                .formatHex(address.getAddress());

        return KEY_PREFIX
                + "ip:"
                + hmac("ip:" + addressHex);
    }


    String keyForAccount(
            UUID identityId,
            String identifier
    ) {

        if (identityId != null) {

            return KEY_PREFIX
                    + "account:"
                    + hmac("identity:" + identityId);
        }


        // Unknown accounts receive their own counter too.

        String normalizedIdentifier =

                identifier == null
                        || identifier.length() > 254

                        ? ""

                        : identifier.strip()
                        .toLowerCase(Locale.ROOT);


        return KEY_PREFIX

                + "account:"

                + hmac(
                "unknown:" + normalizedIdentifier
        );
    }


    private void reserve(

            String key,

            int maxAttempts,

            int windowSeconds
    ) {

        Long result;

        try {

            result = redisTemplate.execute(

                    RESERVE_SCRIPT,

                    List.of(key),

                    Integer.toString(maxAttempts),

                    Integer.toString(windowSeconds)
            );

        } catch (DataAccessException ex) {

            throw serviceUnavailable();
        }


        if (result == null) {

            throw serviceUnavailable();
        }


        if (result == 0L) {

            throw new AveraException(

                    AveraException.Kind.TOO_MANY_REQUESTS,

                    "STAFF_LOGIN_RATE_LIMITED",

                    "Too many authentication attempts. "
                            + "Please try again later."
            );
        }


        if (result != 1L) {

            throw serviceUnavailable();
        }
    }


    private String hmac(String value) {

        try {

            Mac mac = Mac.getInstance(
                    HMAC_ALGORITHM
            );

            mac.init(secretKey);

            byte[] digest = mac.doFinal(

                    ("avera:staff-login:v1\n" + value)
                            .getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of()
                    .formatHex(digest);

        } catch (GeneralSecurityException ex) {

            throw new IllegalStateException(
                    "Authentication lookup key generation failed",
                    ex
            );
        }
    }


    private static DefaultRedisScript<Long> createScript() {

        DefaultRedisScript<Long> script =
                new DefaultRedisScript<>();

        script.setLocation(

                new ClassPathResource(
                        "redis/staff/reserve-login-attempt.lua"
                )
        );

        script.setResultType(Long.class);

        return script;
    }


    private AveraException serviceUnavailable() {

        return new AveraException(

                AveraException.Kind.SERVICE_UNAVAILABLE,

                "STAFF_AUTH_SERVICE_UNAVAILABLE",

                "Staff authentication is temporarily unavailable."
        );
    }
}