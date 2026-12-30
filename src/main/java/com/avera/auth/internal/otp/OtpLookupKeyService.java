package com.avera.auth.internal.otp;

import lombok.RequiredArgsConstructor;

import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.util.HexFormat;
import java.util.Objects;

@Component
@RequiredArgsConstructor
public class OtpLookupKeyService {

    private final OtpHmac otpHmac;


    public String mobileKey(String canonicalMobileNumber) {

        if (canonicalMobileNumber == null
                || !canonicalMobileNumber.matches(
                "^[+][1-9][0-9]{1,14}$")) {

            throw new IllegalArgumentException(
                    "Canonical mobile number is required"
            );
        }

        return otpHmac.compute(
                "mobile-lookup\n"
                        + canonicalMobileNumber
        );
    }


    public String ipKey(InetAddress clientAddress) {

        Objects.requireNonNull(clientAddress);

        byte[] addressBytes = clientAddress.getAddress();

        String canonicalAddress =
                HexFormat.of().formatHex(addressBytes);

        return otpHmac.compute(
                "ip-lookup\n"
                        + canonicalAddress
        );
    }
}