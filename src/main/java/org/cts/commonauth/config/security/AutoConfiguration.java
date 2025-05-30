package org.cts.commonauth.config.security;

import org.cts.commonauth.exceptions.ExceptionHandlingFilter;
import org.springframework.boot.autoconfigure.AutoConfigurationExcludeFilter;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.FilterType;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.mvc.support.DefaultHandlerExceptionResolver;

/**
 * This class enables component scanning for the common-auth library without causing circular references.
 * It explicitly excludes auto-configuration classes to prevent circular imports.
 */
@Configuration
@ComponentScan(
    basePackages = {"org.cts.commonauth.service", "org.cts.commonauth.config", "org.cts.commonauth.exceptions"},
    excludeFilters = {
        @ComponentScan.Filter(type = FilterType.CUSTOM, classes = TypeExcludeFilter.class),
        @ComponentScan.Filter(type = FilterType.CUSTOM, classes = AutoConfigurationExcludeFilter.class)
    }
)
public class AutoConfiguration {

    @Bean(name = "commonAuthExceptionResolver")
    public HandlerExceptionResolver commonAuthExceptionResolver() {
        return new DefaultHandlerExceptionResolver();
    }

    /**
     * Registers the ExceptionHandlingFilter in the filter chain with high precedence
     * to catch exceptions from subsequent filters.
     */
    @Bean
    public FilterRegistrationBean<ExceptionHandlingFilter> exceptionHandlingFilterRegistration(ExceptionHandlingFilter filter) {
        FilterRegistrationBean<ExceptionHandlingFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.addUrlPatterns("/*");
        return registration;
    }
}
