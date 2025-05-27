package org.cts.commonauth.config.security;


import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;

/**
 * This class enables automatic detection and configuration of beans in consuming applications.
 */
@Configuration
@ComponentScan(basePackages = {"org.cts.commonauth.service", "org.cts.commonauth.grpc", "org.cts.commonauth.config"})
public class AutoConfiguration {
}


