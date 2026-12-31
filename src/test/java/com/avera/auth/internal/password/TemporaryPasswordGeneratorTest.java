package com.avera.auth.internal.password;

import com.avera.auth.internal.config.StaffPasswordProperties;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class TemporaryPasswordGeneratorTest {

    private StaffPasswordProperties properties;

    private TemporaryPasswordGenerator generator;


    @BeforeEach
    void setUp() {

        properties =
                new StaffPasswordProperties(
                        15,
                        128
                );

        generator =
                new TemporaryPasswordGenerator(
                        properties
                );
    }


    @Test
    void generatesPasswordWithDefaultLength() {

        String password = generator.generate();

        assertNotNull(password);

        assertEquals(
                15,
                password.length()
        );
    }


    @Test
    void generatesPasswordUsingAllowedCharacters() {

        String password = generator.generate();

        assertTrue(
                password.matches(
                        "[A-Za-z0-9_-]{15}"
                )
        );
    }


    @Test
    void generatesDifferentPasswords() {

        String first = generator.generate();

        String second = generator.generate();

        assertNotEquals(first, second);
    }


    @Test
    void generatesUniquePasswordsAcrossMultipleRequests() {

        Set<String> passwords = new HashSet<>();

        for (int i = 0; i < 100; i++) {

            assertTrue(
                    passwords.add(
                            generator.generate()
                    )
            );
        }

        assertEquals(
                100,
                passwords.size()
        );
    }


    @Test
    void respectsIncreasedMinimumPasswordLength() {

        StaffPasswordProperties customProperties =
                new StaffPasswordProperties(
                        64,
                        128
                );

        TemporaryPasswordGenerator customGenerator =
                new TemporaryPasswordGenerator(
                        customProperties
                );

        String password =
                customGenerator.generate();

        assertEquals(
                64,
                password.length()
        );
    }


    @Test
    void supportsMaximumConfiguredPasswordLength() {

        StaffPasswordProperties customProperties =
                new StaffPasswordProperties(
                        128,
                        128
                );

        TemporaryPasswordGenerator customGenerator =
                new TemporaryPasswordGenerator(
                        customProperties
                );

        String password =
                customGenerator.generate();

        assertEquals(
                128,
                password.length()
        );
    }


    @Test
    void generatedPasswordSatisfiesPasswordPolicy() {

        StaffPasswordPolicy policy =
                new StaffPasswordPolicy(
                        properties
                );

        String password =
                generator.generate();

        assertEquals(

                password,

                policy.validateNewPassword(
                        password
                )
        );
    }
}