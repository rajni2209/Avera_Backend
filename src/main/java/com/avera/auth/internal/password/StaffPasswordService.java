package com.avera.auth.internal.password;

import org.springframework.beans.factory.annotation.Qualifier;

import org.springframework.security.crypto.password.PasswordEncoder;

import org.springframework.stereotype.Service;

@Service
public class StaffPasswordService {

    private final StaffPasswordPolicy passwordPolicy;

    private final PasswordEncoder passwordEncoder;


    public StaffPasswordService(

            StaffPasswordPolicy passwordPolicy,

            @Qualifier("staffPasswordEncoder")
            PasswordEncoder passwordEncoder
    ) {

        this.passwordPolicy = passwordPolicy;

        this.passwordEncoder = passwordEncoder;
    }


    public String encodeNewPassword(
            String rawPassword
    ) {

        String validatedPassword =
                passwordPolicy.validateNewPassword(
                        rawPassword
                );


        return passwordEncoder.encode(
                validatedPassword
        );
    }


    public boolean matches(
            String rawPassword,
            String encodedPassword
    ) {

        if (encodedPassword == null
                || encodedPassword.isBlank()) {

            return false;
        }


        return passwordPolicy
                .normalizeCandidate(rawPassword)

                .map(password ->

                        passwordEncoder.matches(

                                password,

                                encodedPassword
                        )
                )

                .orElse(false);
    }


    public boolean needsUpgrade(
            String encodedPassword
    ) {

        if (encodedPassword == null
                || encodedPassword.isBlank()) {

            throw new IllegalArgumentException(
                    "Stored password hash is required."
            );
        }


        return passwordEncoder.upgradeEncoding(
                encodedPassword
        );
    }
}