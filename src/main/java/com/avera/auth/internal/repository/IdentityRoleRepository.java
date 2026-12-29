package com.avera.auth.internal.repository;

import com.avera.auth.internal.entity.IdentityRole;
import com.avera.auth.internal.entity.IdentityRoleId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.UUID;

public interface IdentityRoleRepository
        extends JpaRepository<IdentityRole, IdentityRoleId> {

    List<IdentityRole> findAllById_IdentityId(
            UUID identityId
    );


    @Query(
            value = """
            SELECT DISTINCT p.code
            FROM auth_identities i

            JOIN auth_identity_roles ir
                ON i.id = ir.identity_id

            JOIN auth_roles r
                ON ir.role_id = r.id

            JOIN auth_role_permissions rp
                ON r.id = rp.role_id

            JOIN auth_permissions p
                ON rp.permission_id = p.id

            WHERE i.id = :identityId
              AND i.status = 'ACTIVE'
              AND r.is_active = TRUE
              AND r.role_scope IN (
                  'ACCOUNT', 'ORGANIZATION'
              )
              AND (
                  i.identity_type = 'CUSTOMER'
                  OR EXISTS (
                      SELECT 1
                      FROM auth_password_credentials pc
                      WHERE pc.identity_id = i.id
                        AND pc.must_change_password = FALSE
                  )
              )
            """,
            nativeQuery = true
    )
    List<String> findBasePermissionCodes(
            @Param("identityId") UUID identityId
    );
}