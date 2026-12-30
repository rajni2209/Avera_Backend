package com.avera;


import com.avera.auth.internal.config.OtpProperties;

import com.avera.auth.internal.otp.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class OtpCryptoTest {

    private static final OtpPurpose PURPOSE =
            OtpPurpose.CUSTOMER_LOGIN;

    private static final String TEST_KEY =
            "0123456789abcdef0123456789abcdef";

    private static final UUID CHALLENGE_ID =
            UUID.fromString(
                    "00000000-0000-0000-0000-000000000001"
            );

    private OtpGenerator generator;

    private OtpHashService hashService;

    private OtpLookupKeyService lookupKeyService;


    @BeforeEach
    void setUp() {

        OtpProperties properties =
                createProperties(TEST_KEY);

        OtpHmac hmac = new OtpHmac(properties);

        generator = new OtpGenerator(properties);

        hashService = new OtpHashService(
                hmac,
                properties
        );

        lookupKeyService =
                new OtpLookupKeyService(hmac);
    }


    @Test
    void generatesSixDigitOtp() {

        String otp = generator.generate();

        assertEquals(6, otp.length());

        assertTrue(otp.matches("[0-9]{6}"));
    }


    @Test
    void consistentlyGeneratesValidOtpFormat() {

        for (int i = 0; i < 100; i++) {

            assertTrue(
                    generator.generate()
                            .matches("[0-9]{6}")
            );
        }
    }


    @Test
    void acceptsLeadingZeroOtp() {

        assertTrue(
                hashService.isValidFormat("012345")
        );
    }


    @Test
    void rejectsInvalidOtpFormats() {

        assertFalse(
                hashService.isValidFormat(null)
        );

        assertFalse(
                hashService.isValidFormat("12345")
        );

        assertFalse(
                hashService.isValidFormat("1234567")
        );

        assertFalse(
                hashService.isValidFormat("12AB56")
        );

        assertFalse(
                hashService.isValidFormat("12 456")
        );
    }


    @Test
    void producesExpectedHmacForKnownInput() {

        String result = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "012345"
        );

        assertEquals(
                "bec80319b47ca1fe9b1879a9837e6867a"
                        + "90dc2860c14c07f3a17868f04e0a22f",
                result
        );
    }


    @Test
    void producesSameHashForSameChallengeAndOtp() {

        String first = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482193"
        );

        String second = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482193"
        );

        assertEquals(first, second);

        assertTrue(first.matches("[0-9a-f]{64}"));
    }


    @Test
    void producesDifferentHashesForDifferentOtps() {

        String first = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482193"
        );

        String second = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482194"
        );

        assertNotEquals(first, second);
    }


    @Test
    void producesDifferentHashesForDifferentChallenges() {

        String first = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482193"
        );

        String second = hashService.hash(
                PURPOSE,
                UUID.randomUUID(),
                "482193"
        );

        assertNotEquals(first, second);
    }


    @Test
    void producesDifferentHashForDifferentSecret() {

        OtpProperties otherProperties =
                createProperties(
                        "abcdef0123456789abcdef0123456789"
                );

        OtpHashService otherHashService =
                new OtpHashService(
                        new OtpHmac(otherProperties),
                        otherProperties
                );

        String first = hashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482193"
        );

        String second = otherHashService.hash(
                PURPOSE,
                CHALLENGE_ID,
                "482193"
        );

        assertNotEquals(first, second);
    }


    @Test
    void generatesConsistentMobileLookupKey() {

        String first = lookupKeyService.mobileKey(
                "+919876543210"
        );

        String second = lookupKeyService.mobileKey(
                "+919876543210"
        );

        assertEquals(first, second);

        assertTrue(first.matches("[0-9a-f]{64}"));
    }


    @Test
    void generatesDifferentKeysForDifferentMobiles() {

        assertNotEquals(

                lookupKeyService.mobileKey(
                        "+919876543210"
                ),

                lookupKeyService.mobileKey(
                        "+919876543211"
                )
        );
    }


    @Test
    void rejectsNonCanonicalMobileLookupInput() {

        assertThrows(
                IllegalArgumentException.class,
                () -> lookupKeyService.mobileKey(
                        "9876543210"
                )
        );
    }


    @Test
    void generatesSameKeyForEquivalentIpv6Addresses()
            throws Exception {

        InetAddress first = InetAddress.getByName(
                "2001:db8::1"
        );

        InetAddress second = InetAddress.getByName(
                "2001:0db8:0000:0000:0000:0000:0000:0001"
        );

        assertEquals(
                lookupKeyService.ipKey(first),
                lookupKeyService.ipKey(second)
        );
    }


    @Test
    void generatesDifferentKeysForDifferentIpAddresses()
            throws Exception {

        InetAddress first =
                InetAddress.getByName("192.0.2.1");

        InetAddress second =
                InetAddress.getByName("192.0.2.2");

        assertNotEquals(
                lookupKeyService.ipKey(first),
                lookupKeyService.ipKey(second)
        );
    }


    private OtpProperties createProperties(
            String rawKey
    ) {

        String encodedKey = Base64.getEncoder()
                .encodeToString(
                        rawKey.getBytes(
                                StandardCharsets.UTF_8
                        )
                );

        return new OtpProperties(

                6,

                Duration.ofMinutes(5),

                Duration.ofSeconds(60),

                5,

                Duration.ofMinutes(15),

                5,

                30,

                Duration.ofMinutes(15),

                10,

                60,

                encodedKey
        );
    }
}