package com.avera.auth.internal.service;

import com.avera.auth.api.AuthorizationQuery;
import com.avera.auth.internal.repository.IdentityRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
class AuthorizationQueryService
        implements AuthorizationQuery {

    private final IdentityRoleRepository
            identityRoleRepository;


    @Override
    public Set<String> findBasePermissions(
            UUID identityId
    ) {

        return Set.copyOf(
                identityRoleRepository
                        .findBasePermissionCodes(identityId)
        );
    }
}