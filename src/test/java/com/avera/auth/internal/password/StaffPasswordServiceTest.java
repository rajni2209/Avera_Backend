package com.avera.auth.internal.password;

import com.avera.auth.internal.config.StaffPasswordProperties;
import com.avera.common.api.AveraException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class StaffPasswordServiceTest {

    private static final String PASSWORD =
            "Mountain River Coffee";

    private StaffPasswordPolicy passwordPolicy;

    private StaffPasswordService passwordService;


    @BeforeEach
    void setUp() {

        StaffPasswordProperties properties =
                new StaffPasswordProperties(15, 128);


        passwordPolicy =
                new StaffPasswordPolicy(properties);


        PasswordEncoder encoder =
                new DelegatingPasswordEncoder(

                        "argon2id-v1",

                        Map.of(

                                "argon2id-v1",

                                new Argon2PasswordEncoder(

                                        16,
                                        32,
                                        1,
                                        19 * 1024,
                                        2
                                )
                        )
                );


        passwordService =
                new StaffPasswordService(

                        passwordPolicy,

                        encoder
                );
    }


    @Test
    void acceptsValidPassphrase() {

        assertEquals(

                PASSWORD,

                passwordPolicy.validateNewPassword(
                        PASSWORD
                )
        );
    }


    @Test
    void acceptsPasswordAtMinimumLength() {

        String password = "RiverMountain24";

        assertEquals(

                15,

                password.length()
        );

        assertEquals(

                password,

                passwordPolicy.validateNewPassword(
                        password
                )
        );
    }


    @Test
    void rejectsShortPassword() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword("short123")
        );


        assertEquals(

                "INVALID_PASSWORD",

                exception.getCode()
        );
    }


    @Test
    void acceptsPasswordAtMaximumLength() {

        String password = "River123".repeat(16);


        assertEquals(

                128,

                password.length()
        );


        assertEquals(

                password,

                passwordPolicy.validateNewPassword(
                        password
                )
        );
    }


    @Test
    void rejectsPasswordExceedingMaximumLength() {

        assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword(
                                "a".repeat(129)
                        )
        );
    }


    @Test
    void rejectsNullPassword() {

        assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword(null)
        );
    }


    @Test
    void rejectsBlankPassword() {

        assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword(
                                " ".repeat(20)
                        )
        );
    }


    @Test
    void rejectsCommonPassword() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword(
                                "password123456789"
                        )
        );


        assertEquals(

                "PASSWORD_TOO_COMMON",

                exception.getCode()
        );
    }


    @Test
    void rejectsCommonPasswordRegardlessOfCase() {

        AveraException exception = assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword(
                                "AVERACOFFEE12345"
                        )
        );


        assertEquals(

                "PASSWORD_TOO_COMMON",

                exception.getCode()
        );
    }


    @Test
    void rejectsControlCharacters() {

        assertThrows(

                AveraException.class,

                () -> passwordPolicy
                        .validateNewPassword(
                                "Mountain\nRiver Coffee"
                        )
        );
    }


    @Test
    void preservesIntentionalSpaces() {

        String password =
                " Mountain River Coffee ";


        assertEquals(

                password,

                passwordPolicy.validateNewPassword(
                        password
                )
        );
    }


    @Test
    void encodesPasswordUsingArgon2id() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertNotEquals(

                PASSWORD,

                encodedPassword
        );


        assertTrue(

                encodedPassword.startsWith(
                        "{argon2id-v1}$argon2id$"
                )
        );


        assertTrue(

                encodedPassword.contains(
                        "m=19456,t=2,p=1"
                )
        );


        assertFalse(
                encodedPassword.contains(PASSWORD)
        );
    }


    @Test
    void generatesDifferentHashesForSamePassword() {

        String first =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        String second =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertNotEquals(first, second);


        assertTrue(
                passwordService.matches(
                        PASSWORD,
                        first
                )
        );


        assertTrue(
                passwordService.matches(
                        PASSWORD,
                        second
                )
        );
    }


    @Test
    void matchesCorrectPassword() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertTrue(

                passwordService.matches(

                        PASSWORD,

                        encodedPassword
                )
        );
    }


    @Test
    void rejectsIncorrectPassword() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertFalse(

                passwordService.matches(

                        "Incorrect Staff Password",

                        encodedPassword
                )
        );
    }


    @Test
    void passwordMatchingIsCaseSensitive() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertFalse(

                passwordService.matches(

                        "mountain river coffee",

                        encodedPassword
                )
        );
    }


    @Test
    void passwordMatchingPreservesSpaces() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertFalse(

                passwordService.matches(

                        PASSWORD + " ",

                        encodedPassword
                )
        );
    }


    @Test
    void matchesEquivalentUnicodeRepresentations() {

        String composed =
                "Mountain Caf\u00e9 Coffee";

        String decomposed =
                "Mountain Cafe\u0301 Coffee";


        String encodedPassword =
                passwordService.encodeNewPassword(
                        composed
                );


        assertTrue(

                passwordService.matches(

                        decomposed,

                        encodedPassword
                )
        );
    }


    @Test
    void rejectsMissingStoredPasswordHash() {

        assertFalse(

                passwordService.matches(
                        PASSWORD,
                        null
                )
        );


        assertFalse(

                passwordService.matches(
                        PASSWORD,
                        ""
                )
        );
    }


    @Test
    void rejectsMissingSubmittedPassword() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertFalse(

                passwordService.matches(

                        null,

                        encodedPassword
                )
        );
    }


    @Test
    void currentEncodingDoesNotRequireUpgrade() {

        String encodedPassword =
                passwordService.encodeNewPassword(
                        PASSWORD
                );


        assertFalse(

                passwordService.needsUpgrade(
                        encodedPassword
                )
        );
    }


    @Test
    void encodingWithWeakerParametersRequiresUpgrade() {

        PasswordEncoder weakerEncoder =
                new Argon2PasswordEncoder(

                        16,
                        32,
                        1,
                        16 * 1024,
                        2
                );


        String olderHash =

                "{argon2id-v1}"

                        + weakerEncoder.encode(PASSWORD);


        assertTrue(

                passwordService.matches(

                        PASSWORD,

                        olderHash
                )
        );


        assertTrue(

                passwordService.needsUpgrade(
                        olderHash
                )
        );
    }
}