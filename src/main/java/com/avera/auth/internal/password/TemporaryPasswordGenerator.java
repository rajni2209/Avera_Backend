package com.avera.auth.internal.password;

import com.avera.auth.internal.config.StaffPasswordProperties;

import org.springframework.stereotype.Component;

import java.security.SecureRandom;

@Component
public class TemporaryPasswordGenerator {

    private static final String CHARACTERS =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    + "abcdefghijklmnopqrstuvwxyz"
                    + "0123456789"
                    + "-_";

    private static final int DEFAULT_LENGTH = 15;

    private final SecureRandom secureRandom =
            new SecureRandom();

    private final StaffPasswordProperties properties;


    public TemporaryPasswordGenerator(
            StaffPasswordProperties properties
    ) {

        this.properties = properties;
    }


    public String generate() {

        int length = Math.min(

                properties.maxLength(),

                Math.max(
                        DEFAULT_LENGTH,
                        properties.minLength()
                )
        );

        StringBuilder password =
                new StringBuilder(length);

        for (int i = 0; i < length; i++) {

            int index = secureRandom.nextInt(
                    CHARACTERS.length()
            );

            password.append(
                    CHARACTERS.charAt(index)
            );
        }

        return password.toString();
    }
}