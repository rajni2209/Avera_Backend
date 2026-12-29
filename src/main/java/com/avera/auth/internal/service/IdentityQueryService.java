package com.avera.auth.internal.service;

import com.avera.auth.api.IdentityQuery;
import com.avera.auth.api.IdentityView;
import com.avera.auth.internal.repository.AuthIdentityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;


@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class IdentityQueryService implements IdentityQuery {

    private final AuthIdentityRepository repository;


    @Override
    public Optional<IdentityView> findIdentity(UUID identityId) {
        return repository.findById(identityId)
                .map(identity -> new IdentityView(
                        identity.getId(),
                        identity.getIdentityType(),
                        identity.getStatus()
                ));
    }
}
