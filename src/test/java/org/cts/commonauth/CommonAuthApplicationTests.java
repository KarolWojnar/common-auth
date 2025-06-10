package org.cts.commonauth;

import org.cts.commonauth.config.security.AutoConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest(classes = AutoConfiguration.class)
@ActiveProfiles("test")
class CommonAuthApplicationTests {

    @Test
    void contextLoads() {
    }
}
