package com.avera.auth.api;

public interface CustomerAccessTokenIssuer {

    SessionTokens issueForCustomer(
            CustomerAuthenticationResult authentication,
            String deviceName
    );
}