package com.avera.auth.internal.session;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import java.security.MessageDigest;

import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

class SessionTokenServiceTest {

    private final SessionTokenService tokenService =
            new SessionTokenService();


    // ========================================================
    // TOKEN GENERATION
    // ========================================================

    @Test
    void generatesRefreshToken() {

        GeneratedSessionToken generated =
                tokenService.generateRefreshToken();

        assertEquals(
                SessionTokenPurpose.REFRESH,
                generated.purpose()
        );

        assertTrue(generated.tokenValue().startsWith("avrt_"));

        assertEquals(48, generated.tokenValue().length());

        assertEquals(32, generated.tokenHash().length);
    }


    @Test
    void generatesSessionSelectionToken() {

        GeneratedSessionToken generated =
                tokenService.generateSessionSelectionToken();

        assertEquals(
                SessionTokenPurpose.SESSION_SELECTION,
                generated.purpose()
        );

        assertTrue(generated.tokenValue().startsWith("avst_"));

        assertEquals(48, generated.tokenValue().length());

        assertEquals(32, generated.tokenHash().length);
    }


    @Test
    void generatesExactly256BitsOfRandomSecret() {

        GeneratedSessionToken generated =
                tokenService.generateRefreshToken();

        String encodedSecret =
                generated.tokenValue().substring(5);

        byte[] decodedSecret =
                Base64.getUrlDecoder().decode(encodedSecret);

        assertEquals(32, decodedSecret.length);
    }


    @Test
    void generatesUrlSafeTokensWithoutPadding() {

        for (int i = 0; i < 100; i++) {

            String token =
                    tokenService.generateRefreshToken()
                            .tokenValue();

            assertTrue(token.matches("avrt_[A-Za-z0-9_-]{43}"));

            assertFalse(token.contains("="));
            assertFalse(token.contains("+"));
            assertFalse(token.contains("/"));
        }
    }


    @Test
    void generatesUniqueRefreshTokensAndHashes() {

        Set<String> tokens = new HashSet<>();

        Set<String> hashes = new HashSet<>();

        for (int i = 0; i < 1000; i++) {

            GeneratedSessionToken generated =
                    tokenService.generateRefreshToken();

            assertTrue(tokens.add(generated.tokenValue()));

            assertTrue(
                    hashes.add(
                            HexFormat.of()
                                    .formatHex(generated.tokenHash())
                    )
            );
        }

        assertEquals(1000, tokens.size());

        assertEquals(1000, hashes.size());
    }


    // ========================================================
    // HASH VERIFICATION
    // ========================================================

    @Test
    void reproducesGeneratedRefreshTokenHash() {

        GeneratedSessionToken generated =
                tokenService.generateRefreshToken();

        byte[] calculated =
                tokenService.hashRefreshToken(
                        generated.tokenValue()
                ).orElseThrow();

        assertArrayEquals(
                generated.tokenHash(),
                calculated
        );
    }


    @Test
    void reproducesGeneratedSelectionTokenHash() {

        GeneratedSessionToken generated =
                tokenService.generateSessionSelectionToken();

        byte[] calculated =
                tokenService.hashSessionSelectionToken(
                        generated.tokenValue()
                ).orElseThrow();

        assertArrayEquals(
                generated.tokenHash(),
                calculated
        );
    }


    @Test
    void hashesCompleteTokenUsingSha256() throws Exception {

        GeneratedSessionToken generated =
                tokenService.generateRefreshToken();

        byte[] expected =
                MessageDigest.getInstance("SHA-256")
                        .digest(
                                generated.tokenValue()
                                        .getBytes(
                                                StandardCharsets.US_ASCII
                                        )
                        );

        assertArrayEquals(expected, generated.tokenHash());
    }


    @Test
    void separatesTokenPurposesDuringHashing() {

        String secret = "A".repeat(43);

        byte[] refreshHash =
                tokenService.hashRefreshToken(
                        "avrt_" + secret
                ).orElseThrow();

        byte[] selectionHash =
                tokenService.hashSessionSelectionToken(
                        "avst_" + secret
                ).orElseThrow();

        assertFalse(
                MessageDigest.isEqual(
                        refreshHash,
                        selectionHash
                )
        );
    }


    @Test
    void rejectsRefreshTokenForSessionSelection() {

        String refreshToken =
                tokenService.generateRefreshToken()
                        .tokenValue();

        assertTrue(
                tokenService.hashSessionSelectionToken(
                        refreshToken
                ).isEmpty()
        );
    }


    @Test
    void rejectsSelectionTokenForRefresh() {

        String selectionToken =
                tokenService.generateSessionSelectionToken()
                        .tokenValue();

        assertTrue(
                tokenService.hashRefreshToken(
                        selectionToken
                ).isEmpty()
        );
    }


    // ========================================================
    // MALFORMED TOKEN VALIDATION
    // ========================================================

    @Test
    void rejectsNullAndEmptyTokens() {

        assertTrue(
                tokenService.hashRefreshToken(null).isEmpty()
        );

        assertTrue(
                tokenService.hashRefreshToken("").isEmpty()
        );

        assertTrue(
                tokenService.hashSessionSelectionToken(null)
                        .isEmpty()
        );

        assertTrue(
                tokenService.hashSessionSelectionToken("")
                        .isEmpty()
        );
    }


    @Test
    void rejectsIncorrectTokenLengths() {

        for (int length : new int[]{0, 1, 42, 44, 100, 1000}) {

            String token =
                    "avrt_" + "A".repeat(length);

            assertTrue(
                    tokenService.hashRefreshToken(token)
                            .isEmpty()
            );
        }
    }


    @Test
    void rejectsIncorrectPrefixes() {

        String secret = "A".repeat(43);

        for (String prefix : new String[]{
                "AVRT_",
                "avrx_",
                "token",
                "avst_"
        }) {

            assertTrue(
                    tokenService.hashRefreshToken(
                            prefix + secret
                    ).isEmpty()
            );
        }
    }


    @Test
    void rejectsLeadingAndTrailingWhitespace() {

        String validToken =
                tokenService.generateRefreshToken()
                        .tokenValue();

        for (String token : new String[]{
                " " + validToken,
                validToken + " ",
                "\t" + validToken,
                validToken + "\n"
        }) {

            assertTrue(
                    tokenService.hashRefreshToken(token)
                            .isEmpty()
            );
        }
    }


    @Test
    void rejectsInvalidBase64Characters() {

        for (char invalid : new char[]{
                '+', '/', '=', ' ', '.', ':', '\n', '\u00E9'
        }) {

            String token =
                    "avrt_" + "A".repeat(42) + invalid;

            assertTrue(
                    tokenService.hashRefreshToken(token)
                            .isEmpty()
            );
        }
    }


    @Test
    void rejectsBase64Padding() {

        String token =
                tokenService.generateRefreshToken()
                        .tokenValue();

        assertTrue(
                tokenService.hashRefreshToken(token + "=")
                        .isEmpty()
        );
    }


    @Test
    void rejectsNonCanonicalBase64Encoding() {

        String canonicalToken =
                "avrt_" + "A".repeat(43);

        String nonCanonicalToken =
                "avrt_" + "A".repeat(42) + "B";

        assertTrue(
                tokenService.hashRefreshToken(canonicalToken)
                        .isPresent()
        );

        assertTrue(
                tokenService.hashRefreshToken(nonCanonicalToken)
                        .isEmpty()
        );
    }


    @Test
    void rejectsJwtAsOpaqueToken() {

        String jwt =
                "eyJhbGciOiJSUzI1NiJ9."
                        + "eyJzdWIiOiJ0ZXN0In0."
                        + "signature";

        assertTrue(
                tokenService.hashRefreshToken(jwt).isEmpty()
        );

        assertTrue(
                tokenService.hashSessionSelectionToken(jwt)
                        .isEmpty()
        );
    }


    @Test
    void validatesGeneratedTokenFormats() {

        GeneratedSessionToken refresh =
                tokenService.generateRefreshToken();

        GeneratedSessionToken selection =
                tokenService.generateSessionSelectionToken();

        assertTrue(
                tokenService.isValidFormat(
                        refresh.tokenValue(),
                        SessionTokenPurpose.REFRESH
                )
        );

        assertTrue(
                tokenService.isValidFormat(
                        selection.tokenValue(),
                        SessionTokenPurpose.SESSION_SELECTION
                )
        );

        assertFalse(
                tokenService.isValidFormat(
                        refresh.tokenValue(),
                        SessionTokenPurpose.SESSION_SELECTION
                )
        );
    }


    // ========================================================
    // CONCURRENT TOKEN GENERATION
    // ========================================================

    @Test
    void safelyGeneratesAndHashesTokensConcurrently() {

        Set<String> tokens =
                ConcurrentHashMap.newKeySet();

        IntStream.range(0, 1000)
                .parallel()
                .forEach(index -> {

                    GeneratedSessionToken generated =
                            tokenService.generateRefreshToken();

                    assertTrue(
                            tokens.add(generated.tokenValue())
                    );

                    byte[] calculated =
                            tokenService.hashRefreshToken(
                                    generated.tokenValue()
                            ).orElseThrow();

                    assertArrayEquals(
                            generated.tokenHash(),
                            calculated
                    );
                });

        assertEquals(1000, tokens.size());
    }
}