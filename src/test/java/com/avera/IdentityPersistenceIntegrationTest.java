package com.avera;

import com.avera.auth.api.IdentityQuery;
import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;
import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.PasswordCredential;
import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;
import com.avera.customer.internal.entity.CustomerProfile;
import com.avera.customer.internal.repository.CustomerProfileRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class IdentityPersistenceIntegrationTest {

    @Autowired
    private AuthIdentityRepository identityRepository;

    @Autowired
    private PasswordCredentialRepository credentialRepository;

    @Autowired
    private CustomerProfileRepository profileRepository;

    @Autowired
    private IdentityQuery identityQuery;

    @PersistenceContext
    private EntityManager entityManager;


    @Test
    void createsCustomerIdentityAndProfile() {

        Instant now = Instant.now();

        AuthIdentity identity = identityRepository.saveAndFlush(
                AuthIdentity.createVerifiedCustomer(
                        "+12025550102",
                        now
                )
        );

        CustomerProfile profile = profileRepository.saveAndFlush(
                CustomerProfile.create(identity.getId(), now)
        );

        UUID profileId = profile.getId();
        UUID identityId = identity.getId();

        entityManager.clear();

        CustomerProfile stored = profileRepository
                .findByIdentityId(identityId)
                .orElseThrow();

        assertEquals(profileId, stored.getId());
        assertEquals(identityId, stored.getIdentityId());
        assertEquals(IdentityType.CUSTOMER,
                stored.getIdentityType());
    }


    @Test
    void createsStaffWithTemporaryPassword() {

        Instant now = Instant.now();

        AuthIdentity staff = identityRepository.saveAndFlush(
                AuthIdentity.createStaff(
                        "+12025550103",
                        "staff@avera.example",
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

        UUID staffId = staff.getId();

        entityManager.clear();

        PasswordCredential stored = credentialRepository
                .findById(staffId)
                .orElseThrow();

        assertTrue(stored.isMustChangePassword());

        assertEquals(
                IdentityStatus.PENDING_ACTIVATION,
                identityRepository.findById(staffId)
                        .orElseThrow()
                        .getStatus()
        );
    }


    @Test
    void clearsTemporaryPasswordFlagAfterChange() {

        Instant now = Instant.now();

        AuthIdentity staff = identityRepository.saveAndFlush(
                AuthIdentity.createStaff(
                        "+12025550104",
                        "cashier@avera.example",
                        now
                )
        );

        PasswordCredential credential =
                PasswordCredential.createTemporaryCredential(
                        staff.getId(),
                        "TEST_ONLY_OLD_HASH",
                        now
                );

        entityManager.persist(credential);
        entityManager.flush();

        credential.changePassword(
                "TEST_ONLY_NEW_HASH",
                now.plusSeconds(60)
        );

        entityManager.flush();
        entityManager.clear();

        PasswordCredential stored =  credentialRepository
                .findById(staff.getId())
                .orElseThrow();

        assertFalse(stored.isMustChangePassword());

        assertEquals(
                "TEST_ONLY_NEW_HASH",
                stored.getPasswordHash()
        );
    }


    @Test
    void separatesCustomerAndStaffLoginIdentities() {

        Instant now = Instant.now();
        String mobile = "+12025550105";

        AuthIdentity customer = identityRepository.saveAndFlush(
                AuthIdentity.createVerifiedCustomer(mobile, now)
        );

        AuthIdentity staff = identityRepository.saveAndFlush(
                AuthIdentity.createStaff(mobile, null, now)
        );

        assertNotEquals(customer.getId(), staff.getId());

        entityManager.clear();

        assertEquals(
                customer.getId(),
                identityRepository
                        .findByIdentityTypeAndMobileNumber(
                                IdentityType.CUSTOMER,
                                mobile
                        )
                        .orElseThrow()
                        .getId()
        );

        assertEquals(
                staff.getId(),
                identityRepository
                        .findByIdentityTypeAndMobileNumber(
                                IdentityType.STAFF,
                                mobile
                        )
                        .orElseThrow()
                        .getId()
        );
    }


    @Test
    void exposesIdentityThroughPublicModuleApi() {

        AuthIdentity customer = identityRepository.saveAndFlush(
                AuthIdentity.createVerifiedCustomer(
                        "+12025550106",
                        Instant.now()
                )
        );

        var identity = identityQuery
                .findIdentity(customer.getId())
                .orElseThrow();

        assertEquals(customer.getId(), identity.identityId());
        assertEquals(IdentityType.CUSTOMER, identity.identityType());
        assertTrue(identity.isActive());
    }
}