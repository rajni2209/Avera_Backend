package com.avera.auth.internal.session;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

@Service
public class SessionTokenService {

    private static final int RANDOM_BYTE_LENGTH = 32;

    private static final int TOKEN_LENGTH = 48;

    private static final int ENCODED_SECRET_LENGTH = 43;


    private static final Pattern SECRET_PATTERN =
            Pattern.compile("[A-Za-z0-9_-]{43}");


    private static final Base64.Encoder ENCODER =
            Base64.getUrlEncoder().withoutPadding();


    private static final Base64.Decoder DECODER =
            Base64.getUrlDecoder();


    private final SecureRandom secureRandom =
            new SecureRandom();


    // ========================================================
    // TOKEN GENERATION
    // ========================================================

    public GeneratedSessionToken generateRefreshToken() {

        return generate(SessionTokenPurpose.REFRESH);
    }


    public GeneratedSessionToken generateSessionSelectionToken() {

        return generate(SessionTokenPurpose.SESSION_SELECTION);
    }


    private GeneratedSessionToken generate(
            SessionTokenPurpose purpose
    ) {

        byte[] randomBytes =
                new byte[RANDOM_BYTE_LENGTH];

        try {

            secureRandom.nextBytes(randomBytes);

            String encodedSecret =
                    ENCODER.encodeToString(randomBytes);

            String tokenValue =
                    purpose.getPrefix() + encodedSecret;

            byte[] tokenHash = sha256(tokenValue);

            return new GeneratedSessionToken(
                    purpose,
                    tokenValue,
                    tokenHash
            );

        } finally {

            Arrays.fill(randomBytes, (byte) 0);
        }
    }


    // ========================================================
    // TOKEN VALIDATION AND HASHING
    // ========================================================

    public Optional<byte[]> hashRefreshToken(
            String tokenValue
    ) {

        return hashIfValid(
                tokenValue,
                SessionTokenPurpose.REFRESH
        );
    }


    public Optional<byte[]> hashSessionSelectionToken(
            String tokenValue
    ) {

        return hashIfValid(
                tokenValue,
                SessionTokenPurpose.SESSION_SELECTION
        );
    }


    private Optional<byte[]> hashIfValid(
            String tokenValue,
            SessionTokenPurpose purpose
    ) {

        if (!isValidFormat(tokenValue, purpose)) {

            return Optional.empty();
        }

        return Optional.of(sha256(tokenValue));
    }


    // ========================================================
    // STRICT FORMAT VALIDATION
    // ========================================================

    public boolean isValidFormat(
            String tokenValue,
            SessionTokenPurpose purpose
    ) {

        Objects.requireNonNull(purpose);

        if (tokenValue == null
                || tokenValue.length() != TOKEN_LENGTH
                || !tokenValue.startsWith(purpose.getPrefix())) {

            return false;
        }

        String encodedSecret =
                tokenValue.substring(
                        purpose.getPrefix().length()
                );

        if (encodedSecret.length() != ENCODED_SECRET_LENGTH
                || !SECRET_PATTERN.matcher(encodedSecret).matches()) {

            return false;
        }

        byte[] decodedSecret = null;

        try {

            decodedSecret = DECODER.decode(encodedSecret);

            if (decodedSecret.length != RANDOM_BYTE_LENGTH) {

                return false;
            }

            // Reject non-canonical Base64 representations.

            String canonicalSecret =
                    ENCODER.encodeToString(decodedSecret);

            return canonicalSecret.equals(encodedSecret);

        } catch (IllegalArgumentException ex) {

            return false;

        } finally {

            if (decodedSecret != null) {

                Arrays.fill(decodedSecret, (byte) 0);
            }
        }
    }


    // ========================================================
    // SHA-256 HASHING
    // ========================================================

    private byte[] sha256(String tokenValue) {

        byte[] tokenBytes =
                tokenValue.getBytes(StandardCharsets.US_ASCII);

        try {

            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            return digest.digest(tokenBytes);

        } catch (NoSuchAlgorithmException ex) {

            throw new IllegalStateException(
                    "SHA-256 is unavailable.",
                    ex
            );

        } finally {

            Arrays.fill(tokenBytes, (byte) 0);
        }
    }
}