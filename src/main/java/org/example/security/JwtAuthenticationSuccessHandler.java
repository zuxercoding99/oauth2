package org.example.security;

import java.io.IOException;
import java.util.stream.Collectors;

import org.example.entities.User;
import org.example.services.UserService;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    private final JwtUtil jwtUtil;
    private final UserService userService; // para obtener o crear usuario local

    public JwtAuthenticationSuccessHandler(JwtUtil jwtUtil, UserService userService) {
        this.jwtUtil = jwtUtil;
        this.userService = userService;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException {
        try {
            // 1. Obtener o crear usuario local a partir del OAuth2AuthenticationToken
            User user = userService.getOrCreateUserFromOAuth(authentication);
            var email = user.getEmail();
            var authorities = user.getRoles().stream()
                    .map(role -> new SimpleGrantedAuthority(role.getName()))
                    .collect(Collectors.toList());

            // 2. Generar JWT
            String token = jwtUtil.generateToken(email, authorities);

            // 3. Responder con JSON (puede ser con un DTO, o simplemente un JSON plano)
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setStatus(HttpServletResponse.SC_OK);
            response.getWriter().write("{\"token\":\"" + token + "\"}");
        } catch (Exception e) {
            // Log opcional
            e.printStackTrace();

            // 4. Devolver error controlado en JSON
            response.setStatus(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"error\":\"Internal error during OAuth2 processing\"}");
        }
    }
}