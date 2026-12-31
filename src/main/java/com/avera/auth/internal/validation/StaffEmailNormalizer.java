package com.avera.auth.internal.validation;

import com.avera.common.api.AveraException;

import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.regex.Pattern;

@Component
public class StaffEmailNormalizer {

    private static final Pattern LOCAL_PART =
            Pattern.compile(
                    "[a-z0-9_+%'-]+(?:\\.[a-z0-9_+%'-]+)*"
            );

    private static final Pattern DOMAIN_LABEL =
            Pattern.compile(
                    "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
            );


    public String normalize(String rawEmail) {

        if (rawEmail == null
                || rawEmail.isBlank()
                || rawEmail.length() > 254) {

            throw invalidEmail();
        }

        String input = rawEmail.strip();

        if (!input.chars().allMatch(c -> c >= 33 && c <= 126)) {

            throw invalidEmail();
        }

        String email = input.toLowerCase(Locale.ROOT);

        int separator = email.indexOf('@');

        if (separator <= 0
                || separator != email.lastIndexOf('@')) {

            throw invalidEmail();
        }

        String localPart = email.substring(0, separator);

        String domain = email.substring(separator + 1);

        if (localPart.length() > 64
                || !LOCAL_PART.matcher(localPart).matches()) {

            throw invalidEmail();
        }

        String[] labels = domain.split("\\.", -1);

        if (labels.length < 2) {

            throw invalidEmail();
        }

        for (String label : labels) {

            if (!DOMAIN_LABEL.matcher(label).matches()) {

                throw invalidEmail();
            }
        }

        return email;
    }


    private AveraException invalidEmail() {

        return new AveraException(

                AveraException.Kind.BAD_REQUEST,

                "INVALID_EMAIL_ADDRESS",

                "Please provide a valid email address."
        );
    }
}