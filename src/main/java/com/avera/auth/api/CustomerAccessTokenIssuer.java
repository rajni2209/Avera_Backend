package com.avera.auth.api;

public interface CustomerAccessTokenIssuer {

    AccessToken issueForCustomer(
            CustomerAuthenticationResult authentication
    );
}