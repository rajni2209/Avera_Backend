package com.avera.auth.internal.password;

import com.avera.auth.internal.config.StaffPasswordProperties;
import com.avera.common.api.AveraException;

import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Component
public class StaffPasswordPolicy {

    private static final int MAX_INPUT_LENGTH = 256;

    private static final int MAX_SUPPORTED_CODE_POINTS = 128;

    private final StaffPasswordProperties properties;

    private final Set<String> blockedPasswords;


    public StaffPasswordPolicy(
            StaffPasswordProperties properties
    ) {

        this.properties = properties;

        this.blockedPasswords = loadBlockedPasswords();
    }


    public String validateNewPassword(
            String rawPassword
    ) {

        String password = normalizeCandidate(rawPassword)

                .orElseThrow(() ->

                        invalidPassword(
                                "Invalid password format."
                        )
                );


        int length = password.codePointCount(
                0,
                password.length()
        );


        if (length < properties.minLength()) {

            throw invalidPassword(

                    "Password must contain at least "
                            + properties.minLength()
                            + " characters."
            );
        }


        if (length > properties.maxLength()) {

            throw invalidPassword(

                    "Password must not exceed "
                            + properties.maxLength()
                            + " characters."
            );
        }


        if (password.isBlank()) {
            throw invalidPassword(
                    "Password cannot be blank."
            );
        }


        if (blockedPasswords.contains(

                password.toLowerCase(Locale.ROOT)

        )) {

            throw new AveraException(
                    AveraException.Kind.BAD_REQUEST,
                    "PASSWORD_TOO_COMMON",
                    "Choose a less commonly used password."
            );
        }


        return password;
    }


    Optional<String> normalizeCandidate(
            String rawPassword
    ) {

        if (rawPassword == null

                || rawPassword.isEmpty()

                || rawPassword.length() > MAX_INPUT_LENGTH) {

            return Optional.empty();
        }


        boolean invalidCharacters =
                rawPassword.codePoints()
                        .anyMatch(codePoint ->

                                Character.isISOControl(codePoint)

                                        || Character.getType(codePoint)
                                        == Character.SURROGATE
                        );


        if (invalidCharacters) {

            return Optional.empty();
        }


        String normalized = Normalizer.normalize(

                rawPassword,

                Normalizer.Form.NFC
        );


        int length = normalized.codePointCount(
                0,
                normalized.length()
        );


        if (length > MAX_SUPPORTED_CODE_POINTS) {

            return Optional.empty();
        }


        return Optional.of(normalized);
    }


    private Set<String> loadBlockedPasswords() {

        ClassPathResource resource =
                new ClassPathResource(
                        "security/common-passwords.txt"
                );


        try (BufferedReader reader =
                     new BufferedReader(

                             new InputStreamReader(

                                     resource.getInputStream(),

                                     StandardCharsets.UTF_8
                             )
                     )) {

            Set<String> passwords = reader.lines()

                    .map(String::strip)

                    .filter(line -> !line.isEmpty())

                    .filter(line -> !line.startsWith("#"))

                    .map(line -> Normalizer.normalize(
                            line,
                            Normalizer.Form.NFC
                    ))

                    .map(line ->
                            line.toLowerCase(Locale.ROOT)
                    )

                    .collect(Collectors.toUnmodifiableSet());


            if (passwords.isEmpty()) {

                throw new IllegalStateException(
                        "Password blocklist cannot be empty."
                );
            }


            return passwords;

        } catch (IOException ex) {

            throw new IllegalStateException(

                    "Unable to load password blocklist.",

                    ex
            );
        }
    }


    private AveraException invalidPassword(
            String message
    ) {

        return new AveraException(

                AveraException.Kind.BAD_REQUEST,

                "INVALID_PASSWORD",

                message
        );
    }
}