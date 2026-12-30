package com.avera.auth.internal.otp;

import com.avera.auth.internal.config.OtpProperties;

import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

@Component
public class OtpHmac {

    private static final String ALGORITHM =
            "HmacSHA256";

    private static final String CONTEXT =
            "avera:auth:otp:v1\n";

    private final SecretKeySpec secretKey;


    public OtpHmac(OtpProperties properties) {

        byte[] keyBytes = Base64.getDecoder()
                .decode(properties.hmacKey());

        try {

            if (keyBytes.length < 32) {

                throw new IllegalStateException(
                        "Invalid OTP HMAC key length"
                );
            }

            this.secretKey = new SecretKeySpec(
                    keyBytes,
                    ALGORITHM
            );

        } finally {

            Arrays.fill(keyBytes, (byte) 0);
        }
    }


    String compute(String message) {

        try {

            Mac mac = Mac.getInstance(ALGORITHM);

            mac.init(secretKey);

            byte[] result = mac.doFinal(
                    (CONTEXT + message).getBytes(
                            StandardCharsets.UTF_8
                    )
            );

            return HexFormat.of().formatHex(result);

        } catch (GeneralSecurityException ex) {

            throw new IllegalStateException(
                    "OTP cryptographic operation failed",
                    ex
            );
        }
    }
}