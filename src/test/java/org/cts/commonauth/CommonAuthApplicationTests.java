package org.cts.commonauth;

import org.cts.commonauth.config.security.AutoConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.web.access.WebInvocationPrivilegeEvaluator;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

@SpringBootTest(classes = AutoConfiguration.class)
@ActiveProfiles("test")
class CommonAuthApplicationTests {

    @MockitoBean
    private WebInvocationPrivilegeEvaluator privilegeEvaluator;

    @Test
    void contextLoads() {
    }
}
