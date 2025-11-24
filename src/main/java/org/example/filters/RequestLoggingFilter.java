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
import java.time.Instant;
import java.util.stream.Collectors;

@Component
public class RequestLoggingFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger("requests");

    // @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long startTime = Instant.now().toEpochMilli();
        String requestId = MDC.get("requestId");
        String method = request.getMethod();
        String uri = request.getRequestURI();
        String clientIp = request.getRemoteAddr();

        try {
            System.out.println("Inicio RequestLoggingFilter");
            System.out.println("Usuario: " + getUserFromSecurityContext());
            chain.doFilter(request, response);
            System.out.println("Usuario: " + getUserFromSecurityContext());
            System.out.println("Final RequestLoggingFilter");
        } finally {
            long responseTimeMs = Instant.now().toEpochMilli() - startTime;
            int status = response.getStatus();
            System.out.println("Status: " + status);
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            String user = (auth != null && auth.getName() != null && !auth.getName().equals("anonymous"))
                    ? auth.getName()
                    : "anonymous";
            System.out.println("User in RequestLogging: " + user);
            String roles = auth != null && auth.getAuthorities() != null
                    ? auth.getAuthorities().stream().map(Object::toString).collect(Collectors.joining(","))
                    : "";
            String type = determineType(status);
            String message = determineMessage(status);

            log.info(
                    "REQUEST [type={}, method={}, uri={}, status={}, user={}, roles={}, ip={}, responseTimeMs={}, requestId={}, message={}]",
                    type, method, uri, status, user, roles, clientIp, responseTimeMs, requestId, message);
        }
    }

    private String determineType(int status) {
        if (status >= 200 && status < 300) {
            return "Success";
        }
        return switch (status) {
            case 401 -> "Unauthorized";
            case 403 -> "AccessDenied";
            case 404 -> "NotFound";
            case 500 -> "ServerError";
            default -> "Error";
        };
    }

    private String determineMessage(int status) {
        if (status >= 200 && status < 300) {
            return "Request successful";
        }
        return switch (status) {
            case 401 -> "Unauthorized: Invalid or missing authentication";
            case 403 -> "Access denied: Insufficient permissions";
            case 404 -> "Resource not found";
            case 500 -> "Server error occurred";
            default -> "Request failed";
        };
    }

    // @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/actuator/") || path.startsWith("/public/")
                || path.startsWith("/swagger-ui/") ||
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