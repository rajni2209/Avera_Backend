package com.avera.auth.internal.otp;

import com.avera.auth.internal.config.OtpProperties;

import org.springframework.stereotype.Component;

import java.security.SecureRandom;

@Component
public class OtpGenerator {

    private final OtpProperties properties;

    private final SecureRandom secureRandom =
            new SecureRandom();


    public OtpGenerator(OtpProperties properties) {

        this.properties = properties;
    }


    public String generate() {

        int length = properties.length();

        StringBuilder otp = new StringBuilder(length);

        for (int i = 0; i < length; i++) {

            otp.append(secureRandom.nextInt(10));
        }

        return otp.toString();
    }
}