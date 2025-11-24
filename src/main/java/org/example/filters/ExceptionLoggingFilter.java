package org.example.filters;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

@Component
public class ExceptionLoggingFilter extends OncePerRequestFilter {
    private static final Logger unexpectedErrorLog = LoggerFactory.getLogger("unexpected_errors");
    private final ObjectMapper objectMapper = new ObjectMapper();

    // @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        // Set requestId
        String requestId = UUID.randomUUID().toString();
        MDC.put("requestId", requestId);
        System.out.println("Holis 1");

        String method = req.getMethod();
        String uri = req.getRequestURI();
        String clientIp = req.getRemoteAddr();
        String user = getUserFromSecurityContext();

        try {
            System.out.println("Inicio requestcontext");
            System.out.println("Usuario: " + getUserFromSecurityContext());
            chain.doFilter(req, res);
            System.out.println("Usuario: " + getUserFromSecurityContext());
            System.out.println("Final requestcontext");
        } catch (AccessDeniedException e) {
            throw e; // Let AccessDeniedException be handled by AccessDeniedHandler
        } catch (Exception e) {
            System.out.println("Error en Exception");
            // Log unexpected errors
            unexpectedErrorLog.error(
                    "UNEXPECTED EXCEPTION [type={}, method={}, uri={}, user={}, ip={}, requestId={}, error={}]",
                    e.getClass().getSimpleName(), method, uri, user, clientIp, requestId, e.getMessage(), e);

            // Create ProblemDetail response
            ProblemDetail problem = ProblemDetail.forStatus(HttpStatus.INTERNAL_SERVER_ERROR);
            problem.setTitle("Internal Server Error");
            problem.setDetail("An unexpected error occurred. Please try again later.");
            problem.setProperty("requestId", requestId);

            // Set response
            res.setStatus(HttpStatus.INTERNAL_SERVER_ERROR.value());
            res.setContentType(MediaType.APPLICATION_JSON_VALUE);
            res.getWriter().write(objectMapper.writeValueAsString(problem));
        } finally {
            MDC.clear(); // Clear MDC after request
            System.out.println("Saliendo del mdc");
            System.out.println("Usuario: " + getUserFromSecurityContext());
        }
    }

    // @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/public/") ||
                path.startsWith("/actuator/") ||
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

    // @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE; // Run first
    }
}