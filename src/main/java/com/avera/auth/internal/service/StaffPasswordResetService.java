package com.avera.auth.internal.service;

import com.avera.auth.api.AuthorizationQuery;
import com.avera.auth.api.IdentityType;
import com.avera.auth.api.PermissionCodes;

import com.avera.auth.internal.dto.StaffPasswordResetResult;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.IdentityRole;
import com.avera.auth.internal.entity.Role;
import com.avera.auth.internal.entity.RoleScope;

import com.avera.auth.internal.password.StaffPasswordService;
import com.avera.auth.internal.password.TemporaryPasswordGenerator;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;
import com.avera.auth.internal.repository.IdentityRoleRepository;
import com.avera.auth.internal.repository.RoleRepository;

import com.avera.common.api.AveraException;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import com.avera.auth.internal.session.SessionRevocationService;

import com.avera.auth.internal.entity.SessionRevocationReason;
@Service
public class StaffPasswordResetService {

    private static final String SUPER_ADMIN_ROLE =
            "SUPER_ADMIN";

    private static final Set<String> RESETTABLE_ROLES =
            Set.of(
                    "ADMIN",
                    "SUPPORT_EXECUTIVE",
                    "MARKETING_EXECUTIVE",
                    "FINANCE_EXECUTIVE"
            );

    private final AuthIdentityRepository identityRepository;
    private final PasswordCredentialRepository credentialRepository;
    private final IdentityRoleRepository identityRoleRepository;
    private final RoleRepository roleRepository;
    private final AuthorizationQuery authorizationQuery;
    private final StaffPasswordService passwordService;
    private final TemporaryPasswordGenerator temporaryPasswordGenerator;
    private final Clock clock;
    private final SessionRevocationService sessionRevocationService;


    public StaffPasswordResetService(

            AuthIdentityRepository identityRepository,

            PasswordCredentialRepository credentialRepository,

            IdentityRoleRepository identityRoleRepository,

            RoleRepository roleRepository,

            AuthorizationQuery authorizationQuery,

            StaffPasswordService passwordService,

            TemporaryPasswordGenerator temporaryPasswordGenerator,

            @Qualifier("otpClock") Clock clock, SessionRevocationService sessionRevocationService
    ) {

        this.identityRepository = identityRepository;
        this.credentialRepository = credentialRepository;
        this.identityRoleRepository = identityRoleRepository;
        this.roleRepository = roleRepository;
        this.authorizationQuery = authorizationQuery;
        this.passwordService = passwordService;
        this.temporaryPasswordGenerator = temporaryPasswordGenerator;
        this.clock = clock;
        this.sessionRevocationService = sessionRevocationService;
    }


    @Transactional(isolation = Isolation.READ_COMMITTED)
    public StaffPasswordResetResult resetPassword(

            UUID administratorId,

            UUID targetIdentityId
    ) {

        // 1. Validate identity IDs.

        if (administratorId == null) {

            throw accessDenied();
        }

        if (targetIdentityId == null) {

            throw new AveraException(

                    AveraException.Kind.BAD_REQUEST,

                    "STAFF_IDENTITY_REQUIRED",

                    "Staff identity ID is required."
            );
        }


        // 2. Prevent self-reset.

        if (administratorId.equals(targetIdentityId)) {

            throw accessDenied();
        }


        // 3. Lock both identities in consistent UUID order.

        AuthIdentity administrator;

        AuthIdentity target;

        if (administratorId.compareTo(targetIdentityId) < 0) {

            administrator = identityRepository
                    .findByIdForUpdate(administratorId)
                    .orElseThrow(this::accessDenied);

            target = identityRepository
                    .findByIdForUpdate(targetIdentityId)
                    .orElse(null);

        } else {

            target = identityRepository
                    .findByIdForUpdate(targetIdentityId)
                    .orElse(null);

            administrator = identityRepository
                    .findByIdForUpdate(administratorId)
                    .orElseThrow(this::accessDenied);
        }


        // 4. Validate administrator authorization.

        validateAdministrator(administrator);


        // 5. Validate target staff account.

        if (target == null || !target.isStaff()) {

            throw new AveraException(

                    AveraException.Kind.NOT_FOUND,

                    "STAFF_ACCOUNT_NOT_FOUND",

                    "Staff account was not found."
            );
        }

        if (!target.isActive()
                && !target.isPendingActivation()) {

            throw accountUnavailable();
        }


        // 6. Validate target role restrictions.

        validateTargetRoles(targetIdentityId);


        // 7. Lock target password credentials.

        PasswordCredential credential =
                credentialRepository
                        .findByIdentityForUpdate(
                                targetIdentityId
                        )
                        .orElseThrow(this::accountUnavailable);


        // 8. Generate a new temporary password.

        String temporaryPassword =
                temporaryPasswordGenerator.generate();


        // 9. Ensure the generated password differs
        // from the current password.

        if (passwordService.matches(

                temporaryPassword,

                credential.getPasswordHash()
        )) {

            throw new AveraException(

                    AveraException.Kind.SERVICE_UNAVAILABLE,

                    "PASSWORD_RESET_RETRY_REQUIRED",

                    "Please retry the password reset."
            );
        }


        // 10. Encode the generated password.

        String encodedPassword =
                passwordService.encodeNewPassword(
                        temporaryPassword
                );

        Instant now = clock.instant();


        // 11. Replace existing credentials.

        credential.resetTemporaryPassword(

                encodedPassword,

                now
        );

        sessionRevocationService.revokeAllSessions(
                targetIdentityId,
                SessionRevocationReason.PASSWORD_RESET
        );


        // 12. Return the password reset outcome.

        return new StaffPasswordResetResult(

                target.getId(),

                target.getStatus(),

                credential.isMustChangePassword(),

                now,

                temporaryPassword
        );
    }


    private void validateAdministrator(
            AuthIdentity administrator
    ) {

        if (!administrator.isStaff()
                || !administrator.isActive()) {

            throw accessDenied();
        }


        Set<String> permissions =
                authorizationQuery.findBasePermissions(
                        administrator.getId()
                );

        if (!permissions.contains(
                PermissionCodes.STAFF_RESET_PASSWORD
        )) {

            throw accessDenied();
        }


        Role superAdminRole = roleRepository

                .findByCodeAndActiveTrue(
                        SUPER_ADMIN_ROLE
                )

                .orElseThrow(this::accessDenied);


        if (superAdminRole.getIdentityType()
                != IdentityType.STAFF

                || superAdminRole.getRoleScope()
                != RoleScope.ORGANIZATION) {

            throw accessDenied();
        }


        boolean isSuperAdmin = identityRoleRepository

                .findAllById_IdentityId(
                        administrator.getId()
                )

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


    private void validateTargetRoles(
            UUID targetIdentityId
    ) {

        List<IdentityRole> assignments =
                identityRoleRepository
                        .findAllById_IdentityId(
                                targetIdentityId
                        );

        if (assignments.isEmpty()) {

            throw accessDenied();
        }


        for (IdentityRole assignment : assignments) {

            Role role = roleRepository

                    .findById(
                            assignment.getId().getRoleId()
                    )

                    .orElseThrow(this::accessDenied);


            if (role.getIdentityType()
                    != IdentityType.STAFF

                    || role.getRoleScope()
                    != RoleScope.ORGANIZATION

                    || !RESETTABLE_ROLES.contains(
                    role.getCode()
            )) {

                throw accessDenied();
            }
        }
    }


    private AveraException accessDenied() {

        return new AveraException(

                AveraException.Kind.FORBIDDEN,

                "STAFF_PASSWORD_RESET_FORBIDDEN",

                "You are not authorized to reset this password."
        );
    }


    private AveraException accountUnavailable() {

        return new AveraException(

                AveraException.Kind.FORBIDDEN,

                "STAFF_ACCOUNT_UNAVAILABLE",

                "This staff account is unavailable."
        );
    }
}