package com.avera.common.internal.security;

import jakarta.servlet.DispatcherType;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.http.HttpMethod;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.authorization.AuthorityAuthorizationManager;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;

import org.springframework.security.core.userdetails.UserDetailsService;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;

import org.springframework.security.provisioning.InMemoryUserDetailsManager;

import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfig {

    private final SecurityErrorHandler securityErrorHandler;


    public SecurityConfig(
            SecurityErrorHandler securityErrorHandler
    ) {

        this.securityErrorHandler = securityErrorHandler;
    }


    @Bean
    SecurityFilterChain securityFilterChain(

            HttpSecurity http,

            Environment environment,

            @Qualifier("jwtDecoder")
            ObjectProvider<JwtDecoder> jwtDecoderProvider,

            @Qualifier("averaJwtAuthenticationConverter")
            ObjectProvider<Converter<Jwt, AbstractAuthenticationToken>>
                    jwtConverterProvider

    ) throws Exception {


        boolean development =
                environment.acceptsProfiles(
                        Profiles.of("dev & !prod")
                );


        boolean localJwtEnabled =
                environment.acceptsProfiles(
                        Profiles.of("(dev | test) & !prod")
                );


        boolean localOtpEndpointsEnabled =
                localJwtEnabled

                        && environment.getProperty(

                        "avera.auth.otp.http-enabled",

                        Boolean.class,

                        false
                );


        boolean localStaffEndpointsEnabled =
                localJwtEnabled

                        && environment.getProperty(

                        "avera.auth.staff-login.http-enabled",

                        Boolean.class,

                        false
                );


        http

                .csrf(AbstractHttpConfigurer::disable)

                .formLogin(AbstractHttpConfigurer::disable)

                .httpBasic(AbstractHttpConfigurer::disable)

                .logout(AbstractHttpConfigurer::disable)

                .requestCache(AbstractHttpConfigurer::disable)

                .sessionManagement(session ->

                        session.sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS
                        )
                )

                .exceptionHandling(exception -> exception

                        .authenticationEntryPoint(
                                securityErrorHandler
                        )

                        .accessDeniedHandler(
                                securityErrorHandler
                        )
                )

                .authorizeHttpRequests(authorize -> {


                    authorize.dispatcherTypeMatchers(
                            DispatcherType.ERROR
                    ).permitAll();


                    // Public endpoints.

                    authorize.requestMatchers(

                            HttpMethod.GET,

                            "/api/v1/ping",

                            "/actuator/health"

                    ).permitAll();


                    // Development documentation and monitoring.

                    if (development) {

                        authorize.requestMatchers(

                                HttpMethod.GET,

                                "/swagger-ui.html",

                                "/swagger-ui/**",

                                "/v3/api-docs",

                                "/v3/api-docs/**",

                                "/v3/api-docs.yaml",

                                "/actuator/modulith",

                                "/actuator/metrics",

                                "/actuator/metrics/**"

                        ).permitAll();
                    }


                    // Customer OTP authentication.

                    if (localOtpEndpointsEnabled) {

                        authorize.requestMatchers(

                                HttpMethod.POST,

                                "/api/v1/auth/customer/otp/request",

                                "/api/v1/auth/customer/otp/verify"

                        ).permitAll();
                    }


                    // Staff password authentication.

                    if (localStaffEndpointsEnabled) {

                        authorize.requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/staff/login",
                                "/api/v1/auth/staff/password/change",
                                "/api/v1/auth/staff/session/select",
                                "/api/v1/auth/staff/session/cancel"
                        ).permitAll();
                    }


                    // Local JWT authorization verification.

                    if (localJwtEnabled) {


                        // Any authenticated identity.

                        authorize.requestMatchers(

                                HttpMethod.GET,

                                "/api/v1/auth/me"

                        ).authenticated();


                        // Customer identities only.

                        authorize.requestMatchers(

                                HttpMethod.GET,

                                "/api/v1/auth/verification/customer"

                        ).hasAuthority(
                                "IDENTITY_CUSTOMER"
                        );


                        // Staff identities only.

                        authorize.requestMatchers(

                                HttpMethod.GET,

                                "/api/v1/auth/verification/staff"

                        ).hasAuthority(
                                "IDENTITY_STAFF"
                        );


                        // Staff identity AND staff creation permission.

                        authorize.requestMatchers(

                                HttpMethod.GET,

                                "/api/v1/auth/verification/staff-create"

                        ).access(

                                AuthorizationManagers.allOf(

                                        AuthorityAuthorizationManager
                                                .<RequestAuthorizationContext>hasAuthority(
                                                        "IDENTITY_STAFF"
                                                ),

                                        AuthorityAuthorizationManager
                                                .<RequestAuthorizationContext>hasAuthority(
                                                        "PERMISSION_STAFF_CREATE"
                                                )
                                )
                        );


                        // Customer identity AND profile read permission.

                        authorize.requestMatchers(

                                HttpMethod.GET,

                                "/api/v1/auth/verification/customer-profile"

                        ).access(

                                AuthorizationManagers.allOf(

                                        AuthorityAuthorizationManager
                                                .<RequestAuthorizationContext>hasAuthority(
                                                        "IDENTITY_CUSTOMER"
                                                ),

                                        AuthorityAuthorizationManager
                                                .<RequestAuthorizationContext>hasAuthority(
                                                        "PERMISSION_CUSTOMER_PROFILE_READ_SELF"
                                                )
                                )
                        );
                        authorize.requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/refresh"
                        ).permitAll();

                        authorize.requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/logout"
                        ).authenticated();

                        authorize.requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/logout-all"
                        ).hasAuthority("IDENTITY_STAFF");
                    }


                    // Everything else remains denied.

                    authorize.anyRequest().denyAll();
                });


        // Enable JWT authentication only in dev/test.

        if (localJwtEnabled) {

            http.oauth2ResourceServer(oauth2 -> oauth2

                    .authenticationEntryPoint(
                            securityErrorHandler
                    )

                    .accessDeniedHandler(
                            securityErrorHandler
                    )

                    .jwt(jwt -> jwt

                            .decoder(
                                    jwtDecoderProvider.getObject()
                            )

                            .jwtAuthenticationConverter(
                                    jwtConverterProvider.getObject()
                            )
                    )
            );
        }


        return http.build();
    }


    @Bean
    UserDetailsService userDetailsService() {

        return new InMemoryUserDetailsManager();
    }
}