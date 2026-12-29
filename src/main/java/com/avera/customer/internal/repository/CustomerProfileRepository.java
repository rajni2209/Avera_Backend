package com.avera.customer.internal.repository;

import com.avera.customer.internal.entity.CustomerProfile;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface CustomerProfileRepository
        extends JpaRepository<CustomerProfile, UUID> {

    Optional<CustomerProfile> findByIdentityId(
            UUID identityId
    );

    boolean existsByIdentityId(
            UUID identityId
    );
}