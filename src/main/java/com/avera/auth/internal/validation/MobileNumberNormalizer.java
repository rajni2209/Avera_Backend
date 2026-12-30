package com.avera.auth.internal.validation;

import com.avera.common.api.AveraException;

import com.google.i18n.phonenumbers.NumberParseException;
import com.google.i18n.phonenumbers.PhoneNumberUtil;
import com.google.i18n.phonenumbers.Phonenumber.PhoneNumber;

import org.springframework.stereotype.Component;

@Component
public class MobileNumberNormalizer {

    private static final String DEFAULT_REGION = "IN";

    private static final PhoneNumberUtil PHONE_UTIL =
            PhoneNumberUtil.getInstance();


    public String normalize(String rawMobileNumber) {

        if (rawMobileNumber == null
                || rawMobileNumber.isBlank()
                || rawMobileNumber.length() > 64) {

            throw invalidMobileNumber();
        }

        String input = rawMobileNumber.strip();

        if (!input.matches("[+]?[0-9 ()-]+")) {

            throw invalidMobileNumber();
        }

        String compact = input.replaceAll(
                "[ ()-]", ""
        );

        if (!compact.matches("[0-9]{10}")
                && !compact.matches(
                "^[+][1-9][0-9]{1,14}$")) {

            throw invalidMobileNumber();
        }

        try {

            PhoneNumber number = PHONE_UTIL.parse(
                    compact,
                    DEFAULT_REGION
            );

            if (!PHONE_UTIL.isValidNumber(number)) {

                throw invalidMobileNumber();
            }

            PhoneNumberUtil.PhoneNumberType type =
                    PHONE_UTIL.getNumberType(number);

            if (type != PhoneNumberUtil.PhoneNumberType.MOBILE
                    && type != PhoneNumberUtil.PhoneNumberType
                    .FIXED_LINE_OR_MOBILE) {

                throw invalidMobileNumber();
            }

            return PHONE_UTIL.format(
                    number,
                    PhoneNumberUtil.PhoneNumberFormat.E164
            );

        } catch (NumberParseException ex) {

            throw invalidMobileNumber();
        }
    }


    private AveraException invalidMobileNumber() {

        return new AveraException(
                AveraException.Kind.BAD_REQUEST,
                "INVALID_MOBILE_NUMBER",
                "Please provide a valid mobile number."
        );
    }
}