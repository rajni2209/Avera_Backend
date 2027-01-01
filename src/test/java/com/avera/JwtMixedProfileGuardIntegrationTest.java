package com.avera;

import com.avera.auth.internal.controller.AuthVerificationController;
import com.avera.auth.internal.jwt.JwtTokenService;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;

import org.springframework.core.env.Environment;

import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;

import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {

        "avera.auth.staff-login.http-enabled=true",

        "avera.auth.otp.http-enabled=true"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@ContextConfiguration(

        initializers =
                JwtMixedProfileGuardIntegrationTest
                        .MixedProfileInitializer.class
)
class JwtMixedProfileGuardIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ConfigurableApplicationContext applicationContext;

    @Autowired
    private Environment environment;


    public static class MixedProfileInitializer

            implements ApplicationContextInitializer<
            ConfigurableApplicationContext> {

        @Override
        public void initialize(
                ConfigurableApplicationContext context
        ) {

            context.getEnvironment()
                    .addActiveProfile("dev");

            context.getEnvironment()
                    .addActiveProfile("prod");
        }
    }


    @Test
    void productionOverridesBothLocalProfiles() {

        assertTrue(environment.matchesProfiles("dev"));

        assertTrue(environment.matchesProfiles("test"));

        assertTrue(environment.matchesProfiles("prod"));


        assertTrue(

                applicationContext.getBeansOfType(
                        AuthVerificationController.class
                ).isEmpty()
        );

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
    }


    @Test
    void rejectsAllJwtVerificationEndpoints()
            throws Exception {

        List<String> endpoints = List.of(

                "/api/v1/auth/me",

                "/api/v1/auth/verification/customer",

                "/api/v1/auth/verification/staff",

                "/api/v1/auth/verification/customer-profile",

                "/api/v1/auth/verification/staff-create"
        );


        for (String endpoint : endpoints) {

            mockMvc.perform(get(endpoint))

                    .andExpect(status().isUnauthorized())

                    .andExpect(jsonPath("$.code")
                            .value("AUTHENTICATION_REQUIRED"));
        }
    }


    @Test
    void doesNotExposeDevelopmentDocumentation()
            throws Exception {

        mockMvc.perform(

                        get("/v3/api-docs")
                )

                .andExpect(status().isUnauthorized());


        mockMvc.perform(

                        get("/swagger-ui/index.html")
                )

                .andExpect(status().isUnauthorized());
    }
}