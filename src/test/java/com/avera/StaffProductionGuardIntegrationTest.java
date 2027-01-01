package com.avera;

import com.avera.auth.internal.controller.StaffAuthenticationController;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.avera.auth.internal.controller.AuthVerificationController;
import com.avera.auth.internal.jwt.JwtTokenService;

import org.springframework.http.HttpHeaders;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.FilterChainProxy;

import java.util.List;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@SpringBootTest(properties = {

        "avera.auth.staff-login.http-enabled=true",

        "avera.auth.otp.http-enabled=true"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@ContextConfiguration(
        initializers =
                StaffProductionGuardIntegrationTest
                        .ProductionProfileInitializer.class
)
class StaffProductionGuardIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ConfigurableApplicationContext applicationContext;

    @Autowired
    private Environment environment;

    @Autowired
    private FilterChainProxy springSecurityFilterChain;


    private static final List<String> JWT_VERIFICATION_ENDPOINTS =
            List.of(

                    "/api/v1/auth/me",

                    "/api/v1/auth/verification/customer",

                    "/api/v1/auth/verification/staff",

                    "/api/v1/auth/verification/customer-profile",

                    "/api/v1/auth/verification/staff-create"
            );


    // Activate the production profile guard while retaining
    // the test database and Redis configuration.

    public static class ProductionProfileInitializer
            implements ApplicationContextInitializer<
            ConfigurableApplicationContext> {

        @Override
        public void initialize(
                ConfigurableApplicationContext context
        ) {

            context.getEnvironment()
                    .addActiveProfile("prod");
        }
    }


    @Test
    void doesNotRegisterStaffControllerWhenProductionProfileIsActive() {

        assertTrue(

                environment.matchesProfiles("prod")
        );

        assertEquals(

                Boolean.TRUE,

                environment.getProperty(
                        "avera.auth.staff-login.http-enabled",
                        Boolean.class
                )
        );

        assertTrue(

                applicationContext.getBeansOfType(
                        StaffAuthenticationController.class
                ).isEmpty()
        );
    }


    @Test
    void rejectsStaffLoginWhenProductionProfileIsActive()
            throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/staff/login")

                                .contentType("application/json")

                                .content("""
                                {
                                    "identifier": "manager@example.test",
                                    "password": "River@82"
                                }
                                """)
                )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("AUTHENTICATION_REQUIRED"));
    }


    @Test
    void rejectsPasswordChangeWhenProductionProfileIsActive()
            throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/staff/password/change")

                                .contentType("application/json")

                                .content("""
                                {
                                    "identifier": "manager@example.test",
                                    "currentPassword": "TempPassword82",
                                    "newPassword": "River@82"
                                }
                                """)
                )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("AUTHENTICATION_REQUIRED"));
    }

    @Test
    void doesNotRegisterJwtVerificationControllerInProduction() {

        assertTrue(environment.matchesProfiles("prod"));

        assertTrue(environment.matchesProfiles("test"));

        assertTrue(

                applicationContext.getBeansOfType(
                        AuthVerificationController.class
                ).isEmpty()
        );
    }


    @Test
    void doesNotRegisterLocalJwtComponentsInProduction() {

        assertTrue(

                applicationContext.getBeansOfType(
                        JwtTokenService.class
                ).isEmpty()
        );

        assertTrue(

                applicationContext.getBeansOfType(
                        JwtEncoder.class
                ).isEmpty()
        );

        assertTrue(

                applicationContext.getBeansOfType(
                        JwtDecoder.class
                ).isEmpty()
        );

        assertFalse(

                applicationContext.containsBean(
                        "jwtSigningKeyPair"
                )
        );

        assertFalse(

                applicationContext.containsBean(
                        "averaJwtAuthenticationConverter"
                )
        );
    }


    @Test
    void doesNotEnableBearerTokenAuthenticationFilterInProduction() {

        assertFalse(
                springSecurityFilterChain

                        .getFilterChains()

                        .isEmpty()
        );

        assertTrue(

                springSecurityFilterChain

                        .getFilterChains()

                        .stream()

                        .flatMap(chain ->
                                chain.getFilters().stream()
                        )

                        .noneMatch(filter ->

                                filter instanceof
                                        BearerTokenAuthenticationFilter
                        )
        );
    }


    @Test
    void rejectsAnonymousAccessToJwtVerificationEndpointsInProduction()
            throws Exception {

        for (String endpoint : JWT_VERIFICATION_ENDPOINTS) {

            mockMvc.perform(get(endpoint))

                    .andExpect(status().isUnauthorized())

                    .andExpect(jsonPath("$.code")
                            .value("AUTHENTICATION_REQUIRED"))

                    .andExpect(jsonPath("$.requestId")
                            .exists());
        }
    }


    @Test
    void rejectsBearerRequestsToJwtVerificationEndpointsInProduction()
            throws Exception {

        for (String endpoint : JWT_VERIFICATION_ENDPOINTS) {

            mockMvc.perform(

                            get(endpoint)

                                    .header(

                                            HttpHeaders.AUTHORIZATION,

                                            "Bearer invalid.jwt.token"
                                    )
                    )

                    .andExpect(status().isUnauthorized())

                    .andExpect(jsonPath("$.code")
                            .value("AUTHENTICATION_REQUIRED"));
        }
    }


    @Test
    void deniesAuthenticatedUsersEvenWithAllVerificationAuthorities()
            throws Exception {

        for (String endpoint : JWT_VERIFICATION_ENDPOINTS) {

            mockMvc.perform(

                            get(endpoint)

                                    .with(

                                            user("security-test-user")

                                                    .authorities(

                                                            new SimpleGrantedAuthority(
                                                                    "IDENTITY_CUSTOMER"
                                                            ),

                                                            new SimpleGrantedAuthority(
                                                                    "IDENTITY_STAFF"
                                                            ),

                                                            new SimpleGrantedAuthority(
                                                                    "PERMISSION_STAFF_CREATE"
                                                            ),

                                                            new SimpleGrantedAuthority(
                                                                    "PERMISSION_STAFF_RESET_PASSWORD"
                                                            ),

                                                            new SimpleGrantedAuthority(
                                                                    "PERMISSION_CUSTOMER_PROFILE_READ_SELF"
                                                            ),

                                                            new SimpleGrantedAuthority(
                                                                    "PERMISSION_CUSTOMER_PROFILE_UPDATE_SELF"
                                                            )
                                                    )
                                    )
                    )

                    .andExpect(status().isForbidden())

                    .andExpect(jsonPath("$.code")
                            .value("ACCESS_DENIED"));
        }
    }


    @Test
    void rejectsCustomerOtpRequestEvenWhenHttpPropertyIsEnabled()
            throws Exception {

        assertEquals(

                Boolean.TRUE,

                environment.getProperty(

                        "avera.auth.otp.http-enabled",

                        Boolean.class
                )
        );


        mockMvc.perform(

                        post("/api/v1/auth/customer/otp/request")

                                .contentType("application/json")

                                .content("""
                                    {
                                        "mobileNumber": "+12025550190"
                                    }
                                    """)
                )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("AUTHENTICATION_REQUIRED"));
    }


    @Test
    void rejectsCustomerOtpVerificationWhenProductionProfileIsActive()
            throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/customer/otp/verify")

                                .contentType("application/json")

                                .content("""
                                    {
                                        "challengeId": "00000000-0000-0000-0000-000000000001",
                                        "otp": "123456"
                                    }
                                    """)
                )

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("AUTHENTICATION_REQUIRED"));
    }


    @Test
    void keepsPublicEndpointsAccessibleInProduction()
            throws Exception {

        mockMvc.perform(

                        get("/api/v1/ping")
                )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("UP"));


        mockMvc.perform(

                        get("/actuator/health")
                )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("UP"));
    }
}