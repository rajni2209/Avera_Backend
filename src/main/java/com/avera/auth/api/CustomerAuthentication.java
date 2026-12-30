package com.avera.auth.api;

import java.net.InetAddress;
import java.util.UUID;

public interface CustomerAuthentication {

    CustomerAuthenticationResult authenticate(

            UUID challengeId,

            String otp,

            InetAddress clientAddress
    );
}