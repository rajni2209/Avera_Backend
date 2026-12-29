package com.avera;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class IdentitySchemaIntegrationTest {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private static final String MOBILE =
            "+12025550101";

    @Test
    void allowsSameMobileForCustomerAndStaff() {

        insertCustomer(MOBILE);
        insertStaff(MOBILE);

        Integer count = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM auth_identities
                WHERE mobile_number = ?
                """,
                Integer.class,
                MOBILE
        );

        assertEquals(2, count);
    }

    @Test
    void rejectsDuplicateCustomerMobile() {

        insertCustomer(MOBILE);

        assertThrows(
                DataIntegrityViolationException.class,
                () -> insertCustomer(MOBILE)
        );
    }

    @Test
    void rejectsPasswordCredentialForCustomer() {

        UUID customerId = insertCustomer(MOBILE);

        assertThrows(
                DataIntegrityViolationException.class,
                () -> insertPasswordCredential(customerId)
        );
    }

    @Test
    void allowsPasswordCredentialForStaff() {

        UUID staffId = insertStaff(MOBILE);

        assertEquals(
                1,
                insertPasswordCredential(staffId)
        );
    }

    @Test
    void allowsProfileForCustomer() {

        UUID customerId = insertCustomer(MOBILE);

        assertEquals(
                1,
                insertCustomerProfile(customerId)
        );
    }

    @Test
    void rejectsCustomerProfileForStaff() {

        UUID staffId = insertStaff(MOBILE);

        assertThrows(
                DataIntegrityViolationException.class,
                () -> insertCustomerProfile(staffId)
        );
    }

    @Test
    void rejectsMultipleProfilesForSameIdentity() {

        UUID customerId = insertCustomer(MOBILE);

        insertCustomerProfile(customerId);

        assertThrows(
                DataIntegrityViolationException.class,
                () -> insertCustomerProfile(customerId)
        );
    }

    private UUID insertCustomer(String mobile) {

        UUID id = UUID.randomUUID();

        jdbcTemplate.update(
                """
                INSERT INTO auth_identities
                (
                    id,
                    identity_type,
                    mobile_number,
                    mobile_verified_at,
                    status
                )
                VALUES (
                    ?, 'CUSTOMER', ?,
                    CURRENT_TIMESTAMP, 'ACTIVE'
                )
                """,
                id,
                mobile
        );

        return id;
    }

    private UUID insertStaff(String mobile) {

        UUID id = UUID.randomUUID();

        jdbcTemplate.update(
                """
                INSERT INTO auth_identities
                (
                    id,
                    identity_type,
                    mobile_number,
                    status
                )
                VALUES (
                    ?, 'STAFF', ?,
                    'PENDING_ACTIVATION'
                )
                """,
                id,
                mobile
        );

        return id;
    }

    private int insertPasswordCredential(UUID identityId) {

        return jdbcTemplate.update(
                """
                INSERT INTO auth_password_credentials
                (identity_id, password_hash)
                VALUES (?, ?)
                """,
                identityId,
                "TEST_ONLY_NOT_A_REAL_HASH"
        );
    }

    private int insertCustomerProfile(UUID identityId) {

        return jdbcTemplate.update(
                """
                INSERT INTO customer_profiles
                (id, identity_id)
                VALUES (?, ?)
                """,
                UUID.randomUUID(),
                identityId
        );
    }
}