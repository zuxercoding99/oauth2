package org.example.config;

import org.example.filters.*;
import org.example.security.CustomAccessDeniedHandler;
import org.example.security.JwtAuthenticationSuccessHandler;
import org.example.filters.JwtAuthFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import jakarta.servlet.http.HttpServletResponse;

@Configuration
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {
    private final JwtAuthFilter jwtAuthFilter;
    private final RequestLoggingFilter requestLoggingFilter;
    private final AuthLoggingFilter authLoggingFilter;
    private final ExceptionLoggingFilter requestContextAndExceptionFilter;
    private final RateLimitingFilter rateLimitingFilter;
    private final CustomAccessDeniedHandler accessDeniedHandler;
    private final JwtAuthenticationSuccessHandler jwtAuthenticationSuccessHandler;

    public SecurityConfig(JwtAuthFilter jwtAuthFilter, RequestLoggingFilter requestLoggingFilter,
            AuthLoggingFilter authLoggingFilter, ExceptionLoggingFilter requestContextAndExceptionFilter,
            RateLimitingFilter rateLimitingFilter, CustomAccessDeniedHandler accessDeniedHandler,
            JwtAuthenticationSuccessHandler jwtAuthenticationSuccessHandler) {
        this.jwtAuthFilter = jwtAuthFilter;
        this.requestLoggingFilter = requestLoggingFilter;
        this.authLoggingFilter = authLoggingFilter;
        this.requestContextAndExceptionFilter = requestContextAndExceptionFilter;
        this.rateLimitingFilter = rateLimitingFilter;
        this.accessDeniedHandler = accessDeniedHandler;
        this.jwtAuthenticationSuccessHandler = jwtAuthenticationSuccessHandler;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/swagger-ui.html", "/webjars/**",
                                "/h2-console/**")
                        .permitAll()
                        .requestMatchers("/actuator/health").permitAll()
                        .requestMatchers("/actuator/**").hasRole("ADMIN")
                        .requestMatchers("/auth/**", "/public/**", "/api/test",
                                "/login/oauth2/**")
                        .permitAll()
                        .requestMatchers("/api/admin").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .headers(headers -> headers.frameOptions(frameOptions -> frameOptions.sameOrigin())) // Permitir frames
                                                                                                     // para H2
                .oauth2Login(oauth2 -> oauth2
                        .successHandler(jwtAuthenticationSuccessHandler)
                        .failureHandler((request, response, exception) -> {
                            // Manejo simple de errores: responder con 401 y mensaje JSON
                            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            response.getWriter().write("{\"error\":\"OAuth authentication failed\"}");
                        }))
                .addFilterBefore(requestLoggingFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(authLoggingFilter, RequestLoggingFilter.class)
                .addFilterBefore(jwtAuthFilter, AuthLoggingFilter.class)
                .addFilterBefore(rateLimitingFilter, JwtAuthFilter.class)
                .addFilterBefore(requestContextAndExceptionFilter, RateLimitingFilter.class)
                .exceptionHandling(ex -> ex.accessDeniedHandler(accessDeniedHandler));

        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }
}