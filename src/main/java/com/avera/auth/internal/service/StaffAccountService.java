package com.avera.auth.internal.service;

import com.avera.auth.api.AuthorizationQuery;
import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;
import com.avera.auth.api.PermissionCodes;

import com.avera.auth.internal.dto.StaffAccountRequest;
import com.avera.auth.internal.dto.StaffAccountResult;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.IdentityRole;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.Role;
import com.avera.auth.internal.entity.RoleScope;

import com.avera.auth.internal.password.StaffPasswordService;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.IdentityRoleRepository;
import com.avera.auth.internal.repository.RoleRepository;

import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.auth.internal.validation.StaffEmailNormalizer;

import com.avera.auth.internal.dto.StaffProvisioningResult;
import com.avera.auth.internal.password.TemporaryPasswordGenerator;

import com.avera.common.api.AveraException;

import jakarta.persistence.EntityManager;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

@Service
public class StaffAccountService {

    private static final String SUPER_ADMIN_ROLE =
            "SUPER_ADMIN";

    private static final Set<String> ALLOWED_ROLES =
            Set.of(
                    "ADMIN",
                    "SUPPORT_EXECUTIVE",
                    "MARKETING_EXECUTIVE",
                    "FINANCE_EXECUTIVE"
            );

    private final TemporaryPasswordGenerator temporaryPasswordGenerator;

    private final AuthIdentityRepository identityRepository;

    private final RoleRepository roleRepository;

    private final IdentityRoleRepository identityRoleRepository;

    private final AuthorizationQuery authorizationQuery;

    private final MobileNumberNormalizer mobileNumberNormalizer;

    private final StaffEmailNormalizer emailNormalizer;

    private final StaffPasswordService passwordService;

    private final EntityManager entityManager;

    private final Clock clock;


    public StaffAccountService(

            TemporaryPasswordGenerator temporaryPasswordGenerator,
            AuthIdentityRepository identityRepository,
            RoleRepository roleRepository,
            IdentityRoleRepository identityRoleRepository,
            AuthorizationQuery authorizationQuery,
            MobileNumberNormalizer mobileNumberNormalizer,
            StaffEmailNormalizer emailNormalizer,
            StaffPasswordService passwordService,
            EntityManager entityManager,
            @Qualifier("otpClock") Clock clock
    ) {

        this.temporaryPasswordGenerator = temporaryPasswordGenerator;
        this.identityRepository = identityRepository;
        this.roleRepository = roleRepository;
        this.identityRoleRepository = identityRoleRepository;
        this.authorizationQuery = authorizationQuery;
        this.mobileNumberNormalizer = mobileNumberNormalizer;
        this.emailNormalizer = emailNormalizer;
        this.passwordService = passwordService;
        this.entityManager = entityManager;
        this.clock = clock;
    }


    @Transactional
    public StaffProvisioningResult createStaff(

            UUID creatorIdentityId,

            StaffAccountRequest request
    ) {

        // 1. Validate creator authorization.

        validateCreator(creatorIdentityId);


        // 2. Validate and normalize staff details.

        if (request == null) {

            throw new AveraException(

                    AveraException.Kind.BAD_REQUEST,

                    "INVALID_STAFF_REQUEST",

                    "Staff account details are required."
            );
        }

        String mobileNumber =
                normalizeOptionalMobile(
                        request.mobileNumber()
                );

        String email =
                normalizeOptionalEmail(
                        request.email()
                );


        // 3. Require at least one login identifier.

        if (mobileNumber == null && email == null) {

            throw new AveraException(

                    AveraException.Kind.BAD_REQUEST,

                    "STAFF_LOGIN_IDENTIFIER_REQUIRED",

                    "A mobile number or email address is required."
            );
        }


        // 4. Validate role assignment.

        Role role = resolveAssignableRole(
                request.roleCode()
        );


        // 5. Prevent duplicate staff accounts.

        validateUniqueIdentifiers(
                mobileNumber,
                email
        );


        // 6. Generate and encode temporary password.

        String temporaryPassword =
                temporaryPasswordGenerator.generate();

        String encodedPassword =
                passwordService.encodeNewPassword(
                        temporaryPassword
                );

        Instant now = clock.instant();


        // 7. Create staff identity.

        AuthIdentity identity = AuthIdentity.createStaff(

                mobileNumber,

                email,

                now
        );

        try {

            identity = identityRepository.saveAndFlush(
                    identity
            );

        } catch (DataIntegrityViolationException ex) {

            if (isUniqueViolation(ex)) {

                throw duplicateStaff();
            }

            throw ex;
        }


        // 8. Create password credentials.

        PasswordCredential credential =
                PasswordCredential.createTemporaryCredential(

                        identity.getId(),

                        encodedPassword,

                        now
                );

        entityManager.persist(credential);


        // 9. Assign the requested staff role.

        IdentityRole assignment = IdentityRole.assign(

                identity.getId(),

                role,

                now
        );

        entityManager.persist(assignment);


        // 10. Flush database changes.

        entityManager.flush();


        // 11. Prepare provisioning result.

        StaffAccountResult account =
                new StaffAccountResult(

                        identity.getId(),

                        role.getCode(),

                        identity.getStatus(),

                        true,

                        now
                );


        // 12. Return generated credential for handover.

        return new StaffProvisioningResult(

                account,

                temporaryPassword
        );
    }


    private void validateCreator(UUID creatorIdentityId) {

        if (creatorIdentityId == null) {

            throw accessDenied();
        }

        AuthIdentity creator = identityRepository

                .findByIdForUpdate(creatorIdentityId)

                .orElseThrow(this::accessDenied);


        if (!creator.isStaff() || !creator.isActive()) {

            throw accessDenied();
        }


        Set<String> permissions =
                authorizationQuery.findBasePermissions(
                        creatorIdentityId
                );

        if (!permissions.contains(
                PermissionCodes.STAFF_CREATE
        )) {

            throw accessDenied();
        }


        Role superAdminRole = roleRepository

                .findByCodeAndActiveTrue(SUPER_ADMIN_ROLE)

                .orElseThrow(this::accessDenied);


        if (superAdminRole.getIdentityType()
                != IdentityType.STAFF

                || superAdminRole.getRoleScope()
                != RoleScope.ORGANIZATION) {

            throw accessDenied();
        }


        boolean isSuperAdmin = identityRoleRepository

                .findAllById_IdentityId(creatorIdentityId)

                .stream()

                .anyMatch(assignment ->

                        superAdminRole.getId().equals(
                                assignment.getId().getRoleId()
                        )
                );


        if (!isSuperAdmin) {

            throw accessDenied();
        }
    }


    private Role resolveAssignableRole(String roleCode) {

        if (roleCode == null
                || !ALLOWED_ROLES.contains(roleCode)) {

            throw invalidRole();
        }


        Role role = roleRepository

                .findByCodeAndActiveTrue(roleCode)

                .orElseThrow(this::invalidRole);


        if (role.getIdentityType() != IdentityType.STAFF

                || role.getRoleScope()
                != RoleScope.ORGANIZATION) {

            throw invalidRole();
        }

        return role;
    }


    private void validateUniqueIdentifiers(

            String mobileNumber,

            String email
    ) {

        if (mobileNumber != null

                && identityRepository
                .existsByIdentityTypeAndMobileNumber(

                        IdentityType.STAFF,

                        mobileNumber
                )) {

            throw duplicateStaff();
        }


        if (email != null

                && identityRepository
                .existsByIdentityTypeAndEmail(

                        IdentityType.STAFF,

                        email
                )) {

            throw duplicateStaff();
        }
    }


    private String normalizeOptionalMobile(String mobile) {

        if (mobile == null || mobile.isBlank()) {

            return null;
        }

        return mobileNumberNormalizer.normalize(mobile);
    }


    private String normalizeOptionalEmail(String email) {

        if (email == null || email.isBlank()) {

            return null;
        }

        return emailNormalizer.normalize(email);
    }


    private boolean isUniqueViolation(Throwable failure) {

        Throwable current = failure;

        while (current != null) {

            if (current instanceof SQLException sqlException

                    && "23505".equals(
                    sqlException.getSQLState()
            )) {

                return true;
            }

            if (current.getCause() == current) {

                break;
            }

            current = current.getCause();
        }

        return false;
    }


    private AveraException duplicateStaff() {

        return new AveraException(

                AveraException.Kind.CONFLICT,

                "STAFF_ACCOUNT_ALREADY_EXISTS",

                "A staff account already exists "
                        + "with the supplied login details."
        );
    }


    private AveraException invalidRole() {

        return new AveraException(

                AveraException.Kind.BAD_REQUEST,

                "STAFF_ROLE_NOT_ASSIGNABLE",

                "The requested staff role cannot be assigned."
        );
    }


    private AveraException accessDenied() {

        return new AveraException(

                AveraException.Kind.FORBIDDEN,

                "STAFF_CREATION_FORBIDDEN",

                "You are not authorized to create staff accounts."
        );
    }
}