package com.avera;

import com.avera.auth.internal.otp.OtpService;
import com.avera.auth.internal.otp.OtpVerification;

import com.avera.customer.internal.dto.CustomerLoginResult;
import com.avera.customer.internal.service.CustomerLoginService;

import com.avera.common.api.AveraException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.net.InetAddress;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest
@ActiveProfiles("test")
class CustomerLoginIntegrationTest {

    private static final String MOBILE =
            "+12025550172";

    private static final String OTP =
            "012345";


    @Autowired
    private CustomerLoginService loginService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @MockitoBean
    private OtpService otpService;


    private InetAddress clientAddress;


    @BeforeEach
    void setUp() throws Exception {

        cleanup();

        clientAddress =
                InetAddress.getByName("192.0.2.72");

        when(otpService.verifyCustomerOtp(

                any(UUID.class),

                eq(OTP),

                eq(clientAddress)

        )).thenReturn(

                OtpVerification.verified(MOBILE)
        );
    }


    @AfterEach
    void cleanup() {

        jdbcTemplate.update("""
                DELETE FROM customer_profiles
                WHERE identity_id IN (
                    SELECT id
                    FROM auth_identities
                    WHERE identity_type = 'CUSTOMER'
                    AND mobile_number = ?
                )
                """, MOBILE);


        jdbcTemplate.update("""
                DELETE FROM auth_identity_roles
                WHERE identity_id IN (
                    SELECT id
                    FROM auth_identities
                    WHERE identity_type = 'CUSTOMER'
                    AND mobile_number = ?
                )
                """, MOBILE);


        jdbcTemplate.update("""
                DELETE FROM auth_identities
                WHERE identity_type = 'CUSTOMER'
                AND mobile_number = ?
                """, MOBILE);
    }


    @Test
    void registersNewCustomer() {

        CustomerLoginResult result = login();

        assertNotNull(result.identityId());

        assertNotNull(result.customerId());

        assertTrue(result.newCustomer());

        assertFalse(result.profileCompleted());

        assertEquals(1, countCustomerIdentities());

        assertEquals(1, countCustomerProfiles());

        assertEquals(1, countCustomerRoleAssignments());


        String status = jdbcTemplate.queryForObject("""
                SELECT status
                FROM auth_identities
                WHERE id = ?
                """, String.class, result.identityId());

        assertEquals("ACTIVE", status);
    }


    @Test
    void retrievesExistingCustomerOnSecondLogin() {

        CustomerLoginResult first = login();

        CustomerLoginResult second = login();


        assertTrue(first.newCustomer());

        assertFalse(second.newCustomer());

        assertEquals(
                first.identityId(),
                second.identityId()
        );

        assertEquals(
                first.customerId(),
                second.customerId()
        );

        assertEquals(1, countCustomerIdentities());

        assertEquals(1, countCustomerProfiles());

        assertEquals(1, countCustomerRoleAssignments());
    }


    @Test
    void rejectsInvalidOtpWithoutCreatingCustomer() {

        UUID challengeId = UUID.randomUUID();


        when(otpService.verifyCustomerOtp(

                challengeId,

                OTP,

                clientAddress

        )).thenThrow(

                new AveraException(

                        AveraException.Kind.BAD_REQUEST,

                        "OTP_INVALID_OR_EXPIRED",

                        "The OTP is invalid or has expired."
                )
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> loginService.login(

                        challengeId,

                        OTP,

                        clientAddress
                )
        );


        assertEquals(
                "OTP_INVALID_OR_EXPIRED",
                exception.getCode()
        );

        assertEquals(0, countCustomerIdentities());

        assertEquals(0, countCustomerProfiles());

        assertEquals(0, countCustomerRoleAssignments());
    }


    @Test
    void rejectsDisabledCustomer() {

        CustomerLoginResult registered = login();


        jdbcTemplate.update("""
                UPDATE auth_identities
                SET status = 'DISABLED'
                WHERE id = ?
                """, registered.identityId());


        AveraException exception = assertThrows(

                AveraException.class,

                this::login
        );


        assertEquals(

                "CUSTOMER_ACCOUNT_UNAVAILABLE",

                exception.getCode()
        );

        assertEquals(

                AveraException.Kind.FORBIDDEN,

                exception.getKind()
        );

        assertEquals(1, countCustomerIdentities());
    }


    @Test
    void rejectsExistingCustomerWithoutRole() {

        CustomerLoginResult registered = login();


        jdbcTemplate.update("""
                DELETE FROM auth_identity_roles
                WHERE identity_id = ?
                """, registered.identityId());


        AveraException exception = assertThrows(

                AveraException.class,

                this::login
        );


        assertEquals(

                "CUSTOMER_ROLE_NOT_ASSIGNED",

                exception.getCode()
        );

        assertEquals(0, countCustomerRoleAssignments());
    }


    @Test
    void rejectsExistingIdentityWithoutProfile() {

        CustomerLoginResult registered = login();


        jdbcTemplate.update("""
                DELETE FROM customer_profiles
                WHERE identity_id = ?
                """, registered.identityId());


        AveraException exception = assertThrows(

                AveraException.class,

                this::login
        );


        assertEquals(

                "CUSTOMER_PROFILE_UNAVAILABLE",

                exception.getCode()
        );

        assertEquals(0, countCustomerProfiles());
    }


    @Test
    void identifiesCompletedProfile() {

        CustomerLoginResult registered = login();


        jdbcTemplate.update("""
                UPDATE customer_profiles
                SET display_name = ?
                WHERE id = ?
                """,

                "Test Customer",

                registered.customerId()
        );


        CustomerLoginResult result = login();

        assertTrue(result.profileCompleted());

        assertFalse(result.newCustomer());
    }


    @Test
    void rollsBackIdentityRoleAndProfileTogether() {

        TransactionTemplate transactionTemplate =
                new TransactionTemplate(
                        transactionManager
                );


        assertThrows(

                IllegalStateException.class,

                () -> transactionTemplate.execute(status -> {

                    login();

                    assertEquals(
                            1,
                            countCustomerIdentities()
                    );

                    assertEquals(
                            1,
                            countCustomerProfiles()
                    );

                    assertEquals(
                            1,
                            countCustomerRoleAssignments()
                    );


                    throw new IllegalStateException(
                            "SIMULATED_TRANSACTION_FAILURE"
                    );
                })
        );


        assertEquals(0, countCustomerIdentities());

        assertEquals(0, countCustomerProfiles());

        assertEquals(0, countCustomerRoleAssignments());
    }


    @Test
    void preventsDuplicateConcurrentRegistration()
            throws Exception {

        try (var executor =
                     Executors.newFixedThreadPool(2)) {

            CountDownLatch ready =
                    new CountDownLatch(2);

            CountDownLatch start =
                    new CountDownLatch(1);


            var first = executor.submit(() -> {

                ready.countDown();

                if (!start.await(5, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "START_TIMEOUT"
                    );
                }

                return login();
            });


            var second = executor.submit(() -> {

                ready.countDown();

                if (!start.await(5, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "START_TIMEOUT"
                    );
                }

                return login();
            });


            boolean bothReady =
                    ready.await(5, TimeUnit.SECONDS);

            start.countDown();

            assertTrue(bothReady);


            CustomerLoginResult firstResult =
                    first.get(15, TimeUnit.SECONDS);

            CustomerLoginResult secondResult =
                    second.get(15, TimeUnit.SECONDS);


            assertEquals(

                    firstResult.identityId(),

                    secondResult.identityId()
            );

            assertEquals(

                    firstResult.customerId(),

                    secondResult.customerId()
            );


            assertNotEquals(

                    firstResult.newCustomer(),

                    secondResult.newCustomer()
            );


            assertEquals(1, countCustomerIdentities());

            assertEquals(1, countCustomerProfiles());

            assertEquals(1, countCustomerRoleAssignments());
        }
    }


    @Test
    void keepsCustomerAndStaffIdentitiesSeparate() {

        UUID staffId = UUID.randomUUID();


        jdbcTemplate.update("""
                INSERT INTO auth_identities (

                    id,
                    identity_type,
                    mobile_number,
                    status

                ) VALUES (

                    ?,
                    'STAFF',
                    ?,
                    'PENDING_ACTIVATION'
                )
                """,

                staffId,

                MOBILE
        );


        try {

            CustomerLoginResult result = login();

            assertNotEquals(
                    staffId,
                    result.identityId()
            );

            assertTrue(result.newCustomer());

            assertEquals(1, countCustomerIdentities());


            Integer staffCount =
                    jdbcTemplate.queryForObject("""
                            SELECT COUNT(*)
                            FROM auth_identities
                            WHERE id = ?
                            AND identity_type = 'STAFF'
                            """,

                            Integer.class,

                            staffId
                    );

            assertEquals(1, staffCount);

        } finally {

            jdbcTemplate.update("""
                    DELETE FROM auth_identities
                    WHERE id = ?
                    """, staffId);
        }
    }


    private CustomerLoginResult login() {

        return loginService.login(

                UUID.randomUUID(),

                OTP,

                clientAddress
        );
    }


    private int countCustomerIdentities() {

        return jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM auth_identities
                WHERE identity_type = 'CUSTOMER'
                AND mobile_number = ?
                """,

                Integer.class,

                MOBILE
        );
    }


    private int countCustomerProfiles() {

        return jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM customer_profiles cp
                JOIN auth_identities ai
                    ON ai.id = cp.identity_id
                WHERE ai.identity_type = 'CUSTOMER'
                AND ai.mobile_number = ?
                """,

                Integer.class,

                MOBILE
        );
    }


    private int countCustomerRoleAssignments() {

        return jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM auth_identity_roles ir
                JOIN auth_identities ai
                    ON ai.id = ir.identity_id
                JOIN auth_roles r
                    ON r.id = ir.role_id
                WHERE ai.identity_type = 'CUSTOMER'
                AND ai.mobile_number = ?
                AND r.code = 'CUSTOMER'
                """,

                Integer.class,

                MOBILE
        );
    }
}