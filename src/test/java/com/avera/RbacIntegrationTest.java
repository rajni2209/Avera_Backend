package com.avera;

import com.avera.auth.api.AuthorizationQuery;
import com.avera.auth.api.IdentityType;
import com.avera.auth.api.PermissionCodes;
import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.IdentityRole;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.entity.Role;
import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PermissionRepository;
import com.avera.auth.internal.repository.RoleRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class RbacIntegrationTest {

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private PermissionRepository permissionRepository;

    @Autowired
    private AuthIdentityRepository identityRepository;

    @Autowired
    private AuthorizationQuery authorizationQuery;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @PersistenceContext
    private EntityManager entityManager;


    @Test
    void loadsInitialRolesAndPermissions() {

        assertEquals(9L, roleRepository.count());

        assertEquals(4L, permissionRepository.count());

        assertTrue(
                roleRepository.findByCode("CUSTOMER")
                        .isPresent()
        );

        assertTrue(
                permissionRepository
                        .findByCode(PermissionCodes.STAFF_CREATE)
                        .isPresent()
        );
    }


    @Test
    void resolvesCustomerPermissions() {

        UUID customerId = createCustomer();

        assignRole(customerId, "CUSTOMER");

        Set<String> permissions =
                authorizationQuery.findBasePermissions(
                        customerId
                );

        assertEquals(
                Set.of(
                        PermissionCodes.CUSTOMER_PROFILE_READ_SELF,
                        PermissionCodes.CUSTOMER_PROFILE_UPDATE_SELF
                ),
                permissions
        );
    }


    @Test
    void rejectsStaffRoleForCustomer() {

        UUID customerId = createCustomer();

        Role role = getRole("SUPER_ADMIN");

        assertThrows(
                DataIntegrityViolationException.class,
                () -> jdbcTemplate.update(
                        """
                        INSERT INTO auth_identity_roles
                        (
                            identity_id,
                            role_id,
                            identity_type,
                            role_scope
                        )
                        VALUES (
                            ?, ?, 'STAFF', 'ORGANIZATION'
                        )
                        """,
                        customerId,
                        role.getId()
                )
        );
    }


    @Test
    void rejectsStaffPermissionForCustomerRole() {

        Role customerRole = getRole("CUSTOMER");

        UUID permissionId = permissionRepository
                .findByCode(PermissionCodes.STAFF_CREATE)
                .orElseThrow()
                .getId();

        assertThrows(
                DataIntegrityViolationException.class,
                () -> jdbcTemplate.update(
                        """
                        INSERT INTO auth_role_permissions
                        (
                            role_id,
                            permission_id,
                            identity_type
                        )
                        VALUES (?, ?, 'CUSTOMER')
                        """,
                        customerRole.getId(),
                        permissionId
                )
        );
    }


    @Test
    void rejectsUnscopedOutletRoleAssignment() {

        UUID staffId = createStaff();

        Role outletRole = getRole("OUTLET_MANAGER");

        assertThrows(
                IllegalArgumentException.class,
                () -> IdentityRole.assign(
                        staffId,
                        outletRole,
                        Instant.now()
                )
        );

        assertThrows(
                DataIntegrityViolationException.class,
                () -> jdbcTemplate.update(
                        """
                        INSERT INTO auth_identity_roles
                        (
                            identity_id,
                            role_id,
                            identity_type,
                            role_scope
                        )
                        VALUES (?, ?, 'STAFF', 'OUTLET')
                        """,
                        staffId,
                        outletRole.getId()
                )
        );
    }


    @Test
    void returnsNoPermissionsForDisabledIdentity() {

        UUID customerId = createCustomer();

        assignRole(customerId, "CUSTOMER");

        updateIdentityStatus(customerId, "DISABLED");

        assertTrue(
                authorizationQuery
                        .findBasePermissions(customerId)
                        .isEmpty()
        );
    }


    @Test
    void excludesInactiveRoles() {

        UUID customerId = createCustomer();

        assignRole(customerId, "CUSTOMER");

        Role role = getRole("CUSTOMER");

        role.deactivate(Instant.now());

        entityManager.flush();

        assertTrue(
                authorizationQuery
                        .findBasePermissions(customerId)
                        .isEmpty()
        );
    }


    @Test
    void returnsNoPermissionsForPendingStaff() {

        UUID staffId = createStaff();

        assignRole(staffId, "SUPER_ADMIN");

        assertTrue(
                authorizationQuery
                        .findBasePermissions(staffId)
                        .isEmpty()
        );
    }


    @Test
    void returnsNoPermissionsWhenPasswordChangeRequired() {

        UUID staffId = createStaff();

        assignRole(staffId, "SUPER_ADMIN");

        updateIdentityStatus(staffId, "ACTIVE");

        assertTrue(
                authorizationQuery
                        .findBasePermissions(staffId)
                        .isEmpty()
        );
    }


    @Test
    void resolvesStaffPermissionsAfterPasswordChange() {

        UUID staffId = createStaff();

        assignRole(staffId, "SUPER_ADMIN");

        updateIdentityStatus(staffId, "ACTIVE");

        PasswordCredential credential =
                entityManager.find(
                        PasswordCredential.class,
                        staffId
                );

        credential.changePassword(
                "TEST_ONLY_NEW_HASH",
                Instant.now()
        );

        entityManager.flush();
        entityManager.clear();

        assertEquals(
                Set.of(
                        PermissionCodes.STAFF_CREATE,
                        PermissionCodes.STAFF_RESET_PASSWORD
                ),
                authorizationQuery.findBasePermissions(staffId)
        );
    }


    @Test
    void rejectsDuplicateRoleAssignment() {

        UUID customerId = createCustomer();

        assignRole(customerId, "CUSTOMER");

        Role role = getRole("CUSTOMER");

        assertThrows(
                DataIntegrityViolationException.class,
                () -> jdbcTemplate.update(
                        """
                        INSERT INTO auth_identity_roles
                        (
                            identity_id,
                            role_id,
                            identity_type,
                            role_scope
                        )
                        VALUES (?, ?, 'CUSTOMER', 'ACCOUNT')
                        """,
                        customerId,
                        role.getId()
                )
        );
    }


    private UUID createCustomer() {

        AuthIdentity identity =
                identityRepository.saveAndFlush(
                        AuthIdentity.createVerifiedCustomer(
                                "+12025550110",
                                Instant.now()
                        )
                );

        return identity.getId();
    }


    private UUID createStaff() {

        Instant now = Instant.now();

        AuthIdentity staff =
                identityRepository.saveAndFlush(
                        AuthIdentity.createStaff(
                                "+12025550111",
                                "rbac@avera.example",
                                now
                        )
                );

        PasswordCredential credential =
                PasswordCredential.createTemporaryCredential(
                        staff.getId(),
                        "TEST_ONLY_TEMPORARY_HASH",
                        now
                );

        entityManager.persist(credential);
        entityManager.flush();

        return staff.getId();
    }


    private Role getRole(String code) {

        return roleRepository
                .findByCode(code)
                .orElseThrow();
    }


    private void assignRole(
            UUID identityId,
            String roleCode
    ) {

        Role role = getRole(roleCode);

        IdentityRole assignment = IdentityRole.assign(
                identityId,
                role,
                Instant.now()
        );

        entityManager.persist(assignment);
        entityManager.flush();
    }


    private void updateIdentityStatus(
            UUID identityId,
            String status
    ) {

        jdbcTemplate.update(
                """
                UPDATE auth_identities
                SET status = ?
                WHERE id = ?
                """,
                status,
                identityId
        );

        entityManager.clear();
    }
}