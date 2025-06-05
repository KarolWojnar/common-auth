package org.cts.commonauth.exceptions;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

import java.io.IOException;

@Component
@ControllerAdvice
public class AuthExceptionHandler {
    private final ObjectMapper objectMapper = new ObjectMapper();

    @ExceptionHandler(InvalidCookiesException.class)
    public ResponseEntity<GeneralError> handleInvalidCookiesException(InvalidCookiesException e) {
        return ResponseEntity
                .status(HttpStatus.UNAUTHORIZED)
                .body(new GeneralError("Invalid Cookies Error", e.getMessage()));
    }

    public void handleInvalidCookiesExceptionInFilter(HttpServletResponse response, InvalidCookiesException e) throws IOException {
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType("application/json");
        GeneralError error = new GeneralError("Invalid Cookies Error", e.getMessage());
        response.getWriter().write(objectMapper.writeValueAsString(error));
    }

    @ExceptionHandler(InvalidRequestException.class)
    public ResponseEntity<GeneralError> handleInvalidRequestException(InvalidRequestException e) {
        return ResponseEntity
                .badRequest()
                .body(new GeneralError("Invalid Request Error", e.getMessage()));
    }

    public void handleInvalidRequestExceptionInFilter(HttpServletResponse response, InvalidRequestException e) throws IOException {
        response.setStatus(HttpStatus.BAD_REQUEST.value());
        response.setContentType("application/json");
        GeneralError error = new GeneralError("Invalid Request Error", e.getMessage());
        response.getWriter().write(objectMapper.writeValueAsString(error));
    }

    @ExceptionHandler(InvalidTokenException.class)
    public ResponseEntity<GeneralError> handleInvalidTokenException(InvalidTokenException e) {
        return ResponseEntity
                .status(HttpStatus.UNAUTHORIZED)
                .body(new GeneralError("Invalid Token Error", e.getMessage()));
    }

    public void handleInvalidTokenExceptionInFilter(HttpServletResponse response, InvalidTokenException e) throws IOException {
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType("application/json");
        GeneralError error = new GeneralError("Invalid Token Error", e.getMessage());
        response.getWriter().write(objectMapper.writeValueAsString(error));
    }
}
