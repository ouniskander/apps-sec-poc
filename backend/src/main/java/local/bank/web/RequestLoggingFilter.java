package local.bank.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingRequestWrapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * TOPIC 08 (A09): "request logging, for troubleshooting" — and the planted flaw. It
 * writes the Authorization header and the request body to stdout, so every bearer
 * token the bank issues ends up in the container logs, replayable by anyone who can
 * read them: an SRE, a log aggregator, a misconfigured bucket. Deleted at 08-fixed.
 */
@Component
public class RequestLoggingFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RequestLoggingFilter.class);

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        ContentCachingRequestWrapper wrapped = new ContentCachingRequestWrapper(request);
        filterChain.doFilter(wrapped, response);
        String body = new String(wrapped.getContentAsByteArray(), StandardCharsets.UTF_8);
        log.info("{} {} | Authorization: {} | body: {}",
                request.getMethod(), request.getRequestURI(),
                request.getHeader("Authorization"), body);
    }
}
