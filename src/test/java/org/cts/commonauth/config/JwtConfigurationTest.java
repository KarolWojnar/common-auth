package org.cts.commonauth.config;

import org.cts.commonauth.config.security.CommonAuthJwtConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;

import java.security.interfaces.RSAPublicKey;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ContextConfiguration(classes = {CommonAuthJwtConfig.class})
@ActiveProfiles("test")
class JwtConfigurationTest {

    @Autowired
    private CommonAuthJwtConfig jwtConfig;

    private static final String PUBLIC_KEY_BASE64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3miFZUDzHny53Xo4ELkUUHaarTXOyL77vy9XYdeunmuHZbfGyN4Wqivg+QZAGz8c26ux08eJTsttW4EBhI71atdVW1vnzDCts1i0iqqSOjp2Z4vBb8/O3XtTW2CnwKLuiS7AXqTGoaXKQu+HVeZeK23HVQnrr8YD3jXREx1iVr/4KAWFWQ0SVmXi9pt7EvNgWU8/8J/s0CBxZaJCkgOOB5IY5kdCLMREz9PV/dTA9+gO5SQMcO25xdYrsqbM4Mz76GosaXjd4ezJtNQ2vvlyjLTgMRiKNFpYFNURYghwRNJhZBS/Q8GCE8NF/T+QzQif97tOZL5Q4vwlJ6sELwGhpwIDAQAB";

    private static final String PUBLIC_KEY_PEM = "-----BEGIN PUBLIC KEY-----\n" +
            PUBLIC_KEY_BASE64 + "\n" +
            "-----END PUBLIC KEY-----";

    @Test
    void shouldLoadPublicKeyFromBase64() {
        RSAPublicKey publicKey = CommonAuthJwtConfig.getPublicKeyFromString(PUBLIC_KEY_PEM);
        assertNotNull(publicKey, "Public key should be loaded from Base64");
        assertEquals("RSA", publicKey.getAlgorithm(), "Should be RSA algorithm");
        assertEquals("X.509", publicKey.getFormat(), "Should be X.509 format");
    }

    @Test
    void shouldProperlyProcessConfiguredKey() {
        RSAPublicKey publicKey = jwtConfig.jwtPublicKey();
        assertNotNull(publicKey, "Configured public key should not be null");
        assertEquals("RSA", publicKey.getAlgorithm(), "Should be RSA algorithm");
        assertEquals("X.509", publicKey.getFormat(), "Should be X.509 format");
    }

    @Test
    void shouldThrowExceptionForInvalidKey() {
        Exception exception = assertThrows(RuntimeException.class, () ->
                        CommonAuthJwtConfig.getPublicKeyFromString("invalid-key"),
                "Should throw exception for invalid key"
        );
        assertTrue(exception.getMessage().contains("Error reading public key"));
    }
}
