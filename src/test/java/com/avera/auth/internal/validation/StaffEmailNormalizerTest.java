package com.avera.auth.internal.validation;

import com.avera.common.api.AveraException;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class StaffEmailNormalizerTest {

    private final StaffEmailNormalizer normalizer =
            new StaffEmailNormalizer();


    @Test
    void normalizesUppercaseEmail() {

        assertEquals(
                "manager@example.com",
                normalizer.normalize("Manager@Example.COM")
        );
    }


    @Test
    void removesSurroundingWhitespace() {

        assertEquals(
                "manager@example.com",
                normalizer.normalize(" manager@example.com ")
        );
    }


    @Test
    void acceptsEmailWithPlusAddressing() {

        assertEquals(
                "manager+outlet@example.com",
                normalizer.normalize(
                        "manager+outlet@example.com"
                )
        );
    }


    @Test
    void rejectsNullEmail() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(null)
        );
    }


    @Test
    void rejectsMissingDomain() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize("manager@")
        );
    }


    @Test
    void rejectsMultipleAtSymbols() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "manager@@example.com"
                )
        );
    }


    @Test
    void rejectsConsecutiveDots() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "manager..admin@example.com"
                )
        );
    }


    @Test
    void rejectsInternalWhitespace() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "manager admin@example.com"
                )
        );
    }


    @Test
    void rejectsInvalidDomainLabel() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "manager@-example.com"
                )
        );
    }


    @Test
    void rejectsUnsupportedInternationalEmail() {

        assertThrows(
                AveraException.class,
                () -> normalizer.normalize(
                        "managér@example.com"
                )
        );
    }
}