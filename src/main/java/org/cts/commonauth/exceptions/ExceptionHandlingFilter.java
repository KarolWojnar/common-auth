package org.cts.commonauth.exceptions;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.io.IOException;

@Component
public class ExceptionHandlingFilter extends OncePerRequestFilter {

    private final HandlerExceptionResolver resolver;

    @Autowired
    private AuthExceptionHandler authExceptionHandler;

    public ExceptionHandlingFilter(@Qualifier("commonAuthExceptionResolver") HandlerExceptionResolver resolver) {
        this.resolver = resolver;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws IOException {
        try {
            filterChain.doFilter(request, response);
        } catch (InvalidCookiesException ex) {
            authExceptionHandler.handleInvalidCookiesExceptionInFilter(response, ex);
        } catch (InvalidRequestException ex) {
            authExceptionHandler.handleInvalidRequestExceptionInFilter(response, ex);
        } catch (InvalidTokenException ex) {
            authExceptionHandler.handleInvalidTokenExceptionInFilter(response, ex);
        } catch (Exception ex) {
            resolver.resolveException(request, response, null, ex);
        }
    }
}

