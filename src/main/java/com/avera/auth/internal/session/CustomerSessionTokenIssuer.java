package com.avera.auth.internal.session;

import com.avera.auth.api.CustomerAccessTokenIssuer;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.api.SessionTokens;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class CustomerSessionTokenIssuer
        implements CustomerAccessTokenIssuer {

    private final SessionCreationService sessionCreationService;
    private final SessionTokensFactory tokensFactory;

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public SessionTokens issueForCustomer(
            CustomerAuthenticationResult authentication,
            String deviceName
    ) {

        SessionCreationResult result =
                sessionCreationService.createCustomerSession(
                        authentication.identityId(),
                        deviceName
                );

        return tokensFactory.from(result.session());
    }
}