package com.avera.common.internal.security;

import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfig {

    private final SecurityErrorHandler securityErrorHandler;

    public SecurityConfig(SecurityErrorHandler securityErrorHandler) {
        this.securityErrorHandler = securityErrorHandler;
    }





    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            SecurityErrorHandler handler,
            Environment environment,
            @Qualifier("jwtDecoder")
            ObjectProvider<JwtDecoder> jwtDecoderProvider,

            @Qualifier("averaJwtAuthenticationConverter")
            ObjectProvider<Converter<Jwt, AbstractAuthenticationToken>>
                    jwtConverterProvider
    )throws Exception{



        System.out.println("Avera Security config loded");

        boolean development = environment.acceptsProfiles(
                Profiles.of("dev & !prod")
        );

        boolean localJwtEnabled =
                environment.acceptsProfiles(
                        Profiles.of("(dev | test) & !prod")
                );

        boolean localOtpEndpointsEnabled =

                environment.acceptsProfiles(
                        Profiles.of("(dev | test) & !prod")
                )

                        && "true".equalsIgnoreCase(
                        environment.getProperty(
                                "avera.auth.otp.http-enabled"
                        )
                );

        boolean localStaffEndpointsEnabled =

                environment.acceptsProfiles(
                        Profiles.of("(dev | test) & !prod")
                )

                        && environment.getProperty(

                        "avera.auth.staff-login.http-enabled",

                        Boolean.class,

                        false
                );

        System.out.println("development: " + development);

        System.out.println(
                "Active profiles: "
                        + java.util.Arrays.toString(
                        environment.getActiveProfiles()
                )
        );

        System.out.println(
                "Staff HTTP property: "
                        + environment.getProperty(
                        "avera.auth.staff-login.http-enabled"
                )
        );

        System.out.println(
                "Staff endpoints enabled: "
                        + localStaffEndpointsEnabled
        );

        System.out.println(
                "OTP endpoints enabled: "
                        + localOtpEndpointsEnabled
        );

        http
                .csrf(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(
                        session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .exceptionHandling(
                        exception -> exception
                                .authenticationEntryPoint(securityErrorHandler).accessDeniedHandler(securityErrorHandler))

                .authorizeHttpRequests(authorize -> {
                    authorize.dispatcherTypeMatchers(
                            DispatcherType.ERROR
                    ).permitAll();
                    authorize.requestMatchers(
                            HttpMethod.GET,
                            "/api/v1/ping",
                            "/actuator/health"
                    ).permitAll();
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
                    if (localOtpEndpointsEnabled) {

                        authorize.requestMatchers(

                                HttpMethod.POST,

                                "/api/v1/auth/customer/otp/request",

                                "/api/v1/auth/customer/otp/verify"

                        ).permitAll();
                    }
                    if (localStaffEndpointsEnabled) {

                        authorize.requestMatchers(

                                HttpMethod.POST,

                                "/api/v1/auth/staff/login",

                                "/api/v1/auth/staff/password/change"

                        ).permitAll();
                    }
                    authorize.anyRequest().denyAll();
                });
        if (localJwtEnabled) {

            http.oauth2ResourceServer(oauth2 -> oauth2

                    .authenticationEntryPoint(securityErrorHandler)

                    .accessDeniedHandler(securityErrorHandler)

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
