package org.example.filters;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.example.security.JwtUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.stream.Collectors;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger("security");
    private final JwtUtil jwtUtil;
    private final UserDetailsService userDetailsService;
    private final ObjectMapper objectMapper = new ObjectMapper(); // For JSON serialization

    public JwtAuthFilter(JwtUtil jwtUtil, UserDetailsService uds) {
        this.jwtUtil = jwtUtil;
        this.userDetailsService = uds;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String authHeader = req.getHeader("Authorization");
        String method = req.getMethod();
        String uri = req.getRequestURI();
        String clientIp = req.getRemoteAddr();
        String requestId = MDC.get("requestId");
        String user = "anonymous";

        try {
            if (authHeader != null && authHeader.startsWith("Bearer ")) {
                String token = authHeader.substring(7);
                String username = jwtUtil.extractUsername(token);
                if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                    System.out.println("JwtAuthFilter SecurityContextHolder null");
                    UserDetails userDetails = userDetailsService.loadUserByUsername(username);
                    System.out.println("JwtAuthFilter UserDetails obtenido: " + userDetails.getUsername());
                    if (jwtUtil.validateToken(token, userDetails.getUsername())) {
                        UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                                userDetails, null, userDetails.getAuthorities());
                        System.out.println("Antes del setAuthentication: " + getUserFromSecurityContext());
                        SecurityContextHolder.getContext().setAuthentication(authToken);
                        user = username;
                        System.out.println("Despues del setAuthentication: " + getUserFromSecurityContext());

                        String roles = userDetails.getAuthorities().stream()
                                .map(Object::toString)
                                .collect(Collectors.joining(","));
                        System.out.println("User and rol: " + userDetails.getUsername() + " - " + roles);

                        log.info(
                                "JWT VALIDATION SUCCESS [type=JwtSuccess, method={}, uri={}, user={}, roles={}, ip={}, requestId={}]",
                                method, uri, user, roles, clientIp, requestId);
                    } else {
                        log.warn(
                                "JWT VALIDATION FAILED [type=JwtFailure, method={}, uri={}, user={}, ip={}, requestId={}]",
                                method, uri, user, clientIp, requestId);
                    }
                }
            } else if (uri.startsWith("/api/")) {
                log.warn(
                        "AUTH HEADER MISSING [type=AuthMissing, method={}, uri={}, user={}, ip={}, requestId={}]",
                        method, uri, user, clientIp, requestId);
            }

            System.out.println("Inicio jwtAuth");
            System.out.println("Usuario: " + getUserFromSecurityContext());
            chain.doFilter(req, res);
            System.out.println("Usuario: " + getUserFromSecurityContext());
            System.out.println("Final jwtAuth");

        } catch (JwtException e) {
            System.out.println("Error en JwtException");
            log.warn(
                    "JWT EXCEPTION [type=JwtFailure, method={}, uri={}, user={}, ip={}, requestId={}, error={}]",
                    method, uri, user, clientIp, requestId, e.getMessage());

            // Create ProblemDetail response
            ProblemDetail problem = ProblemDetail.forStatus(HttpStatus.UNAUTHORIZED);
            problem.setTitle("Invalid JWT Token");
            problem.setDetail(e.getMessage());
            problem.setProperty("requestId", requestId);

            // Set response
            res.setStatus(HttpStatus.UNAUTHORIZED.value());
            res.setContentType(MediaType.APPLICATION_JSON_VALUE);
            res.getWriter().write(objectMapper.writeValueAsString(problem));
            return; // Stop filter chain
        } catch (AuthenticationException e) {
            log.warn(
                    "AUTHENTICATION EXCEPTION [type=AuthFailure, method={}, uri={}, user={}, ip={}, requestId={}, error={}]",
                    method, uri, user, clientIp, requestId, e.getMessage());

            ProblemDetail problem = ProblemDetail.forStatus(HttpStatus.UNAUTHORIZED);
            problem.setTitle("Authentication Failed");
            problem.setDetail(e.getMessage());
            problem.setProperty("requestId", requestId);

            res.setStatus(HttpStatus.UNAUTHORIZED.value());
            res.setContentType(MediaType.APPLICATION_JSON_VALUE);
            res.getWriter().write(objectMapper.writeValueAsString(problem));
            return;
        }

    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/public/") ||
                path.startsWith("/actuator/") ||
                path.equals("/auth/login") ||
                path.equals("/auth/register") ||
                path.startsWith("/swagger-ui/") ||
                path.startsWith("/v3/api-docs/") ||
                path.startsWith("/login/oauth2/");
    }

    private String getUserFromSecurityContext() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return (auth != null && auth.getName() != null && !auth.getName().equals("anonymousUser"))
                ? auth.getName()
                : "anonymous";
    }
}