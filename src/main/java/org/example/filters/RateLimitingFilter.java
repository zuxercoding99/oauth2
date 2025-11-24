package org.example.filters;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.example.exceptions.RateLimitException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class RateLimitingFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger("security");
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final ObjectMapper objectMapper = new ObjectMapper(); // For JSON serialization

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String key = resolveKey(request);
        String method = request.getMethod();
        String uri = request.getRequestURI();
        String clientIp = request.getRemoteAddr();
        String requestId = MDC.get("requestId");
        String user = key.startsWith("user:") ? key.substring(5) : "anonymous";

        try {
            Bucket bucket = buckets.computeIfAbsent(key, k -> createBucket(uri));
            long tokens = bucket.getAvailableTokens();
            if (bucket.tryConsume(1)) {
                log.debug(
                        "RATE LIMIT ALLOWED [type=RateLimitAllowed, method={}, uri={}, user={}, ip={}, tokensRemaining={}, requestId={}]",
                        method, uri, user, clientIp, tokens - 1, requestId);
                System.out.println("Inicio RateLimitingFilter");
                System.out.println("Usuario: " + getUserFromSecurityContext());
                chain.doFilter(request, response);
                System.out.println("Usuario: " + getUserFromSecurityContext());
                System.out.println("Fin RateLimiting Filter");
            } else {
                long waitForRefill = bucket.estimateAbilityToConsume(1).getNanosToWaitForRefill() / 1_000_000_000;
                log.warn(
                        "RATE LIMIT EXCEEDED [type=RateLimitExceeded, method={}, uri={}, user={}, ip={}, retryAfterSeconds={}, requestId={}]",
                        method, uri, user, clientIp, waitForRefill, requestId);
                throw new RateLimitException("Too many requests from " + key, waitForRefill);
            }
        } catch (RateLimitException e) {
            log.warn(
                    "RATE LIMIT EXCEPTION [type=RateLimitExceeded, method={}, uri={}, user={}, ip={}, retryAfterSeconds={}, requestId={}, error={}]",
                    method, uri, user, clientIp, e.getRetryAfterSeconds(), requestId, e.getMessage());

            ProblemDetail problem = ProblemDetail.forStatus(HttpStatus.TOO_MANY_REQUESTS);
            problem.setTitle("Too Many Requests");
            problem.setDetail(e.getMessage());
            problem.setProperty("requestId", requestId);

            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.addHeader("Retry-After", String.valueOf(e.getRetryAfterSeconds()));
            response.getWriter().write(objectMapper.writeValueAsString(problem));
            return; // Stop filter chain
        }
    }

    private String resolveKey(HttpServletRequest request) {
        String uri = request.getRequestURI();
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        // User-based limiting for authenticated /api/** endpoints
        if (uri.startsWith("/api/") && auth != null && auth.getName() != null
                && !auth.getName().equals("anonymousUser")) {
            return "user:" + auth.getName();
        }
        // IP-based limiting for public and auth endpoints
        if (uri.startsWith("/public/") || uri.startsWith("/auth/")) {
            return "ip:" + request.getRemoteAddr();
        }
        // Default to IP-based for other cases
        return "ip:" + request.getRemoteAddr();
    }

    private Bucket createBucket(String uri) {
        Bandwidth limit;
        if (uri.startsWith("/auth/register") || uri.startsWith("/api/admin")) {
            // Stricter limit for sensitive endpoints: 20 requests/minute
            limit = Bandwidth.classic(20, Refill.intervally(20, Duration.ofMinutes(1)));
        } else if (uri.startsWith("/api/")) {
            // User-based limit for authenticated endpoints: 100 requests/minute
            limit = Bandwidth.classic(100, Refill.intervally(100, Duration.ofMinutes(1)));
        } else {
            // IP-based limit for public/auth endpoints: 200 requests/minute
            limit = Bandwidth.classic(200, Refill.intervally(200, Duration.ofMinutes(1)));
        }
        return Bucket.builder().addLimit(limit).build();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/actuator/") ||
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