package com.avera.auth.internal.service;

import com.avera.auth.api.CustomerAuthentication;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.IdentityRole;
import com.avera.auth.internal.entity.Role;
import com.avera.auth.internal.entity.RoleScope;

import com.avera.auth.internal.otp.OtpService;
import com.avera.auth.internal.otp.OtpVerification;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.IdentityRoleRepository;
import com.avera.auth.internal.repository.RoleRepository;

import com.avera.common.api.AveraException;

import jakarta.persistence.EntityManager;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Service
public class CustomerAuthenticationService
        implements CustomerAuthentication {

    private static final String CUSTOMER_ROLE_CODE =
            "CUSTOMER";

    private final OtpService otpService;

    private final AuthIdentityRepository identityRepository;

    private final RoleRepository roleRepository;

    private final IdentityRoleRepository identityRoleRepository;

    private final EntityManager entityManager;

    private final Clock clock;


    public CustomerAuthenticationService(

            OtpService otpService,

            AuthIdentityRepository identityRepository,

            RoleRepository roleRepository,

            IdentityRoleRepository identityRoleRepository,

            EntityManager entityManager,

            @Qualifier("otpClock") Clock clock
    ) {

        this.otpService = otpService;

        this.identityRepository = identityRepository;

        this.roleRepository = roleRepository;

        this.identityRoleRepository =
                identityRoleRepository;

        this.entityManager = entityManager;

        this.clock = clock;
    }


    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public CustomerAuthenticationResult authenticate(

            UUID challengeId,

            String otp,

            InetAddress clientAddress
    ) {

        // 1. Verify and consume the OTP.

        OtpVerification verification =
                otpService.verifyCustomerOtp(

                        challengeId,

                        otp,

                        clientAddress
                );


        if (!verification.isVerified()) {

            throw new AveraException(

                    AveraException.Kind.BAD_REQUEST,

                    "OTP_INVALID_OR_EXPIRED",

                    "The OTP is invalid or has expired."
            );
        }


        // 2. Obtain the trusted mobile number.

        String mobileNumber =
                verification.mobileNumber();

        Instant now = clock.instant();


        // 3. Search for an existing customer identity.

        AuthIdentity identity = identityRepository
                .findByMobileForUpdate(

                        IdentityType.CUSTOMER,

                        mobileNumber
                )
                .orElse(null);


        boolean newCustomer = false;


        // 4. Create identity if it does not exist.

        if (identity == null) {

            int inserted =
                    identityRepository
                            .insertVerifiedCustomerIfAbsent(

                                    UUID.randomUUID(),

                                    mobileNumber,

                                    now
                            );


            newCustomer = inserted == 1;


            identity = identityRepository
                    .findByMobileForUpdate(

                            IdentityType.CUSTOMER,

                            mobileNumber
                    )
                    .orElseThrow(
                            this::accountUnavailable
                    );
        }


        // 5. Validate identity status.

        validateIdentity(identity);


        // 6. Retrieve the default customer role.

        Role customerRole = findCustomerRole();


        // 7. Assign role or validate existing assignment.

        if (newCustomer) {

            assignCustomerRole(

                    identity.getId(),

                    customerRole,

                    now
            );

        } else {

            validateCustomerRoleAssignment(

                    identity.getId(),

                    customerRole.getId()
            );
        }


        // 8. Return authenticated identity information.

        return new CustomerAuthenticationResult(

                identity.getId(),

                newCustomer,

                now
        );
    }


    private void validateIdentity(AuthIdentity identity) {

        if (!identity.isCustomer()
                || !identity.isActive()) {

            throw new AveraException(

                    AveraException.Kind.FORBIDDEN,

                    "CUSTOMER_ACCOUNT_UNAVAILABLE",

                    "This customer account is unavailable."
            );
        }
    }


    private Role findCustomerRole() {

        Role role = roleRepository
                .findByCodeAndActiveTrue(CUSTOMER_ROLE_CODE)
                .orElseThrow(this::accountUnavailable);


        if (role.getIdentityType() != IdentityType.CUSTOMER
                || role.getRoleScope() != RoleScope.ACCOUNT) {

            throw accountUnavailable();
        }

        return role;
    }


    private void assignCustomerRole(

            UUID identityId,

            Role role,

            Instant now
    ) {

        IdentityRole assignment = IdentityRole.assign(

                identityId,

                role,

                now
        );

        entityManager.persist(assignment);

        entityManager.flush();
    }


    private void validateCustomerRoleAssignment(

            UUID identityId,

            UUID roleId
    ) {

        boolean assigned = identityRoleRepository
                .findAllById_IdentityId(identityId)
                .stream()
                .anyMatch(assignment ->

                        roleId.equals(
                                assignment.getId().getRoleId()
                        )
                );


        if (!assigned) {

            throw new AveraException(

                    AveraException.Kind.FORBIDDEN,

                    "CUSTOMER_ROLE_NOT_ASSIGNED",

                    "This customer account is unavailable."
            );
        }
    }


    private AveraException accountUnavailable() {

        return new AveraException(

                AveraException.Kind.SERVICE_UNAVAILABLE,

                "CUSTOMER_ACCOUNT_SERVICE_UNAVAILABLE",

                "Unable to process customer account. "
                        + "Please try again later."
        );
    }
}