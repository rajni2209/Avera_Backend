package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

@Entity
@Table(name = "auth_role_permissions")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class RolePermission {

    @EmbeddedId
    private RolePermissionId id;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false)
    private IdentityType identityType;

    @Column(name = "assigned_at",
            nullable = false,
            updatable = false)
    private Instant assignedAt;


    public static RolePermission grant(
            Role role,
            Permission permission,
            Instant now
    ) {

        if (role.getIdentityType()
                != permission.getIdentityType()) {

            throw new IllegalArgumentException(
                    "Role and permission identity types must match"
            );
        }

        RolePermission mapping = new RolePermission();

        mapping.id = new RolePermissionId(
                role.getId(),
                permission.getId()
        );

        mapping.identityType = role.getIdentityType();
        mapping.assignedAt = now;

        return mapping;
    }
}