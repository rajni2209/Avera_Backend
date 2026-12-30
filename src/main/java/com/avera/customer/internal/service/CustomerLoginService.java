package com.avera.customer.internal.service;

import com.avera.auth.api.CustomerAuthentication;
import com.avera.auth.api.CustomerAuthenticationResult;

import com.avera.customer.internal.dto.CustomerLoginResult;
import com.avera.customer.internal.entity.CustomerProfile;
import com.avera.customer.internal.repository.CustomerProfileRepository;

import com.avera.common.api.AveraException;

import lombok.RequiredArgsConstructor;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class CustomerLoginService {

    private final CustomerAuthentication customerAuthentication;

    private final CustomerProfileRepository profileRepository;


    @Transactional(isolation = Isolation.READ_COMMITTED)
    public CustomerLoginResult login(

            UUID challengeId,

            String otp,

            InetAddress clientAddress
    ) {

        // 1. Authenticate customer through BE-01.

        CustomerAuthenticationResult authentication =
                customerAuthentication.authenticate(

                        challengeId,

                        otp,

                        clientAddress
                );


        // 2. Resolve the customer profile.

        CustomerProfile profile;


        if (authentication.newCustomer()) {

            profile = createProfile(authentication);

        } else {

            profile = findExistingProfile(
                    authentication.identityId()
            );
        }


        // 3. Determine profile completion.

        boolean profileCompleted =
                isProfileCompleted(profile);


        // 4. Return the customer login result.

        return new CustomerLoginResult(

                authentication.identityId(),

                profile.getId(),

                authentication.newCustomer(),

                profileCompleted,

                authentication.authenticatedAt()
        );
    }


    private CustomerProfile createProfile(
            CustomerAuthenticationResult authentication
    ) {

        CustomerProfile profile = CustomerProfile.create(

                authentication.identityId(),

                authentication.authenticatedAt()
        );

        return profileRepository.saveAndFlush(profile);
    }


    private CustomerProfile findExistingProfile(
            UUID identityId
    ) {

        return profileRepository
                .findByIdentityId(identityId)
                .orElseThrow(() ->

                        new AveraException(

                                AveraException.Kind
                                        .SERVICE_UNAVAILABLE,

                                "CUSTOMER_PROFILE_UNAVAILABLE",

                                "Unable to retrieve customer profile."
                        )
                );
    }


    private boolean isProfileCompleted(
            CustomerProfile profile
    ) {

        return profile.getDisplayName() != null

                && !profile.getDisplayName().isBlank();
    }
}