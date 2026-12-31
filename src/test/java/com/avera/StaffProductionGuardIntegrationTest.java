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

@SpringBootTest(properties = {

        "avera.auth.staff-login.http-enabled=true"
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
}