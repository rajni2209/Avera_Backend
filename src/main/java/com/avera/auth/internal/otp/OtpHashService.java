package com.avera.auth.internal.otp;

import com.avera.auth.internal.config.OtpProperties;

import lombok.RequiredArgsConstructor;

import org.springframework.stereotype.Component;

import java.util.Objects;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class OtpHashService {

    private final OtpHmac otpHmac;

    private final OtpProperties properties;


    public String hash(
            OtpPurpose purpose,
            UUID challengeId,
            String otp
    ) {

        Objects.requireNonNull(purpose);
        Objects.requireNonNull(challengeId);

        if (!isValidFormat(otp)) {

            throw new IllegalArgumentException(
                    "Invalid OTP format"
            );
        }

        String message =
                "otp\n"
                        + purpose.name() + "\n"
                        + challengeId + "\n"
                        + otp;

        return otpHmac.compute(message);
    }


    public boolean isValidFormat(String otp) {

        return otp != null
                && otp.length() == properties.length()
                && otp.matches("[0-9]+");
    }
}