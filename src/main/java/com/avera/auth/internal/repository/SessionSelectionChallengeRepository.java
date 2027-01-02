package com.avera.auth.internal.repository;

import com.avera.auth.internal.entity.SessionSelectionChallenge;
import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface SessionSelectionChallengeRepository
        extends JpaRepository<SessionSelectionChallenge, UUID> {


    Optional<SessionSelectionChallenge> findByTokenHash(
            byte[] tokenHash
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT c
            FROM SessionSelectionChallenge c
            WHERE c.id = :challengeId
            """)
    Optional<SessionSelectionChallenge> findByIdForUpdate(
            @Param("challengeId") UUID challengeId
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT c
            FROM SessionSelectionChallenge c
            WHERE c.identityId = :identityId
            AND c.status =
                com.avera.auth.internal.entity.SessionSelectionChallengeStatus.ACTIVE
            """)
    Optional<SessionSelectionChallenge> findActiveByIdentityIdForUpdate(
            @Param("identityId") UUID identityId
    );
}