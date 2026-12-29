package com.avera.auth.internal.repository;

import com.avera.auth.internal.entity.RolePermission;
import com.avera.auth.internal.entity.RolePermissionId;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RolePermissionRepository
        extends JpaRepository<RolePermission, RolePermissionId> {

    List<RolePermission> findAllById_RoleId(
            UUID roleId
    );
}