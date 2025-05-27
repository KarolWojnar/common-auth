package org.cts.commonauth;

import org.cts.commonauth.config.security.AutoConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ContextConfiguration;

@SpringBootTest
@ContextConfiguration(classes = {AutoConfiguration.class})
class CommonAuthApplicationTests {

    @Test
    void contextLoads() {
    }
}
