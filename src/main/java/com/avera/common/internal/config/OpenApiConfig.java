package com.avera.common.internal.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

@Configuration(proxyBeanMethods = false)
@Profile("dev & !prod")
public class OpenApiConfig {

    @Bean
    OpenAPI averaOpenApi(){
        return new OpenAPI()
                .info(new Info()
                        .title("Avera Backend API")
                        .version("v1")
                        .description("""
                                Central backend API for AVERA Coffee
                                and Club AVERA.

                                Supports Customer Application,
                                Management Portal and Outlet POS.
                                """)
                ).components(new Components()
                        .addSecuritySchemes(
                                "berearAuth",
                                new SecurityScheme()
                                        .type(SecurityScheme.Type.HTTP)
                                        .scheme("berear")
                                        .bearerFormat("JWT")
                        )
                );
    }

}
