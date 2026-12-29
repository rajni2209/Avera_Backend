package com.avera.auth.internal.repository;

import com.avera.auth.internal.entity.PasswordCredential;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface PasswordCredentialRepository extends JpaRepository<PasswordCredential, UUID> {


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT p
            FROM PasswordCredential p
            WHERE p.identityId = :identityId
            """)
    Optional<PasswordCredential> findByIdentityForUpdate(
            @Param("identityId") UUID identityId
    );

}
