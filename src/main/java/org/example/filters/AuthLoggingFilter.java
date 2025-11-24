package org.example.filters;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class AuthLoggingFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger("security");

    // @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String method = request.getMethod();
        String uri = request.getRequestURI();
        String clientIp = request.getRemoteAddr();
        String requestId = MDC.get("requestId");

        System.out.println("Inicio authLoggingFilter");
        System.out.println("Usuario: " + getUserFromSecurityContext());
        chain.doFilter(request, response);
        System.out.println("Usuario: " + getUserFromSecurityContext());
        System.out.println("Final authLoggingFilter");

        int status = response.getStatus();
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String user = (auth != null && auth.getName() != null && !auth.getName().equals("anonymous"))
                ? auth.getName()
                : "anonymous";
        String type = determineType(uri, status);

        if (type != null) {
            log.info("AUTH_EVENT [type={}, method={}, uri={}, status={}, user={}, ip={}, requestId={}]",
                    type, method, uri, status, user, clientIp, requestId);
        }
    }

    private String determineType(String uri, int status) {
        if (uri.equals("/auth/login")) {
            return status == 200 ? "LoginSuccess" : "LoginFailure";
        } else if (uri.equals("/auth/register")) {
            return status == 200 ? "RegistrationSuccess" : "RegistrationFailure";
        }
        return null;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return !path.equals("/auth/login") && !path.equals("/auth/register");
    }

    private String getUserFromSecurityContext() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return (auth != null && auth.getName() != null && !auth.getName().equals("anonymousUser"))
                ? auth.getName()
                : "anonymous";
    }
}