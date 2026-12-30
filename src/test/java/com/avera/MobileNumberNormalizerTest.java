package com.avera;


import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.common.api.AveraException;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class MobileNumberNormalizerTest {

    private final MobileNumberNormalizer normalizer =
            new MobileNumberNormalizer();


    @Test
    void normalizesIndianNationalMobileNumber() {

        assertEquals(
                "+919876543210",
                normalizer.normalize("9876543210")
        );
    }


    @Test
    void normalizesMobileNumberWithSpaces() {

        assertEquals(
                "+919876543210",
                normalizer.normalize("98765 43210")
        );
    }


    @Test
    void normalizesMobileWithCountryCode() {

        assertEquals(
                "+919876543210",
                normalizer.normalize("+91 98765 43210")
        );
    }


    @Test
    void normalizesMobileNumberWithHyphens() {

        assertEquals(
                "+919876543210",
                normalizer.normalize("+91-98765-43210")
        );
    }


    @Test
    void normalizesExplicitInternationalNumber() {

        assertEquals(
                "+12025550130",
                normalizer.normalize("+1 202-555-0130")
        );
    }


    @Test
    void rejectsNullMobileNumber() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(null)
        );
    }


    @Test
    void rejectsBlankMobileNumber() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(" ")
        );
    }


    @Test
    void rejectsInvalidMobileNumber() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize("12345")
        );
    }


    @Test
    void rejectsAlphabeticMobileNumber() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize("abcdefghij")
        );
    }


    @Test
    void rejectsFixedLineNumber() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "+912240001234"
                )
        );
    }


    @Test
    void rejectsPhoneNumberWithExtension() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "+919876543210 ext 123"
                )
        );
    }
}