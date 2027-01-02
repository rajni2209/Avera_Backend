package com.avera.auth.internal.session;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class GeneratedSessionTokenTest {

    private static final String TOKEN =
            "avrt_" + "A".repeat(43);


    @Test
    void createsGeneratedToken() {

        GeneratedSessionToken generated =
                new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        TOKEN,
                        new byte[32]
                );

        assertEquals(
                SessionTokenPurpose.REFRESH,
                generated.purpose()
        );

        assertEquals(TOKEN, generated.tokenValue());

        assertEquals(32, generated.tokenHash().length);
    }


    @Test
    void defensivelyCopiesInputHash() {

        byte[] hash = new byte[32];

        hash[0] = 10;

        GeneratedSessionToken generated =
                new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        TOKEN,
                        hash
                );

        hash[0] = 20;

        assertEquals(10, generated.tokenHash()[0]);
    }


    @Test
    void defensivelyCopiesReturnedHash() {

        GeneratedSessionToken generated =
                new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        TOKEN,
                        new byte[32]
                );

        byte[] returnedHash = generated.tokenHash();

        returnedHash[0] = 99;

        assertEquals(0, generated.tokenHash()[0]);
    }


    @Test
    void rejectsInvalidHashLength() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        TOKEN,
                        new byte[16]
                )
        );
    }


    @Test
    void rejectsIncorrectPurposePrefix() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new GeneratedSessionToken(
                        SessionTokenPurpose.SESSION_SELECTION,
                        TOKEN,
                        new byte[32]
                )
        );
    }


    @Test
    void rejectsIncorrectTokenLength() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        "avrt_short",
                        new byte[32]
                )
        );
    }


    @Test
    void rejectsNullFields() {

        assertThrows(
                NullPointerException.class,
                () -> new GeneratedSessionToken(
                        null,
                        TOKEN,
                        new byte[32]
                )
        );

        assertThrows(
                NullPointerException.class,
                () -> new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        null,
                        new byte[32]
                )
        );

        assertThrows(
                NullPointerException.class,
                () -> new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        TOKEN,
                        null
                )
        );
    }


    @Test
    void redactsSensitiveValuesInToString() {

        GeneratedSessionToken generated =
                new GeneratedSessionToken(
                        SessionTokenPurpose.REFRESH,
                        TOKEN,
                        new byte[32]
                );

        String output = generated.toString();

        assertFalse(output.contains(TOKEN));

        assertTrue(output.contains("tokenValue=[REDACTED]"));

        assertTrue(output.contains("tokenHash=[REDACTED]"));

        assertTrue(output.contains("REFRESH"));
    }
}