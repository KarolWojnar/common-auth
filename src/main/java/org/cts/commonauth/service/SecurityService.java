package org.cts.commonauth.service;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.WebInvocationPrivilegeEvaluator;
import org.springframework.stereotype.Service;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.List;
import java.util.Map;

@Service
@Slf4j
public class SecurityService {

    private final WebInvocationPrivilegeEvaluator privilegeEvaluator;
    private final ApplicationContext applicationContext;

    public SecurityService(@Lazy WebInvocationPrivilegeEvaluator privilegeEvaluator, ApplicationContext applicationContext) {
        this.privilegeEvaluator = privilegeEvaluator;
        this.applicationContext = applicationContext;
    }

    public boolean requestNeedValidation(HttpServletRequest request) {

        if (hasPreAuthorizeAnnotation(request)) {
            log.debug("Request endpoint has a @PreAuthorize annotation. Validation is required.");
            return true;
        }

        Authentication anonymousAuth = new AnonymousAuthenticationToken(
                "key", "anonymous",
                List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))
        );

        boolean isAllowedForAnonymous = privilegeEvaluator.isAllowed(request.getRequestURI(), anonymousAuth);
        log.debug("Is anonymous access allowed for URI '{}'? {}", request.getRequestURI(), isAllowedForAnonymous);

        return !isAllowedForAnonymous;
    }

    private boolean hasPreAuthorizeAnnotation(HttpServletRequest request) {
        try {
            Map<String, RequestMappingHandlerMapping> handlerMappings =
                    applicationContext.getBeansOfType(RequestMappingHandlerMapping.class);

            for (RequestMappingHandlerMapping handlerMapping : handlerMappings.values()) {
                HandlerExecutionChain handlerChain = handlerMapping.getHandler(request);

                if (handlerChain != null && handlerChain.getHandler() instanceof HandlerMethod handlerMethod) {
                    if (handlerMethod.hasMethodAnnotation(PreAuthorize.class)) {
                        return true;
                    }
                    if (handlerMethod.getBeanType().isAnnotationPresent(PreAuthorize.class)) {
                        return true;
                    }
                }
            }
        } catch (Exception e) {
            log.error("Error while checking for @PreAuthorize annotation.", e);
        }
        return false;
    }
}