package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_identity_roles")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class IdentityRole {

    @EmbeddedId
    private IdentityRoleId id;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false)
    private IdentityType identityType;

    @Enumerated(EnumType.STRING)
    @Column(name = "role_scope",
            nullable = false,
            length = 16,
            updatable = false)
    private RoleScope roleScope;

    @Column(name = "assigned_at",
            nullable = false,
            updatable = false)
    private Instant assignedAt;


    public static IdentityRole assign(
            UUID identityId,
            Role role,
            Instant now
    ) {

        if (!role.isActive()) {
            throw new IllegalArgumentException(
                    "Cannot assign an inactive role"
            );
        }

        if (role.getRoleScope() == RoleScope.OUTLET) {
            throw new IllegalArgumentException(
                    "Outlet roles require an outlet assignment"
            );
        }

        IdentityRole assignment = new IdentityRole();

        assignment.id = new IdentityRoleId(
                identityId,
                role.getId()
        );

        assignment.identityType = role.getIdentityType();
        assignment.roleScope = role.getRoleScope();
        assignment.assignedAt = now;

        return assignment;
    }
}