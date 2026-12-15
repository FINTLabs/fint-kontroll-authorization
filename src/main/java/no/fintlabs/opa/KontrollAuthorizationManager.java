package no.fintlabs.opa;

import lombok.extern.slf4j.Slf4j;
import no.fintlabs.util.AuthenticationUtil;
import no.fintlabs.util.OnlyDevelopers;
import no.vigoiks.resourceserver.security.FintJwtEndUserPrincipal;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.function.Supplier;

@Slf4j
@Component
public final class KontrollAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    private static final String DEVELOPER_ROLE = "https://role-catalog.vigoiks.no/vigo/kontroll/developer";
    private final AuthorizationClient authorizationClient;
    @Value("${fint.kontroll.authorization.authorized-role:rolle}")
    private String authorizedRole;
    @Value("${fint.kontroll.authorization.authorized-admin-role:admin}")
    private String adminRole;
    @Value("${fint.kontroll.authorization.authorized-org-id:vigo.no}")
    private String authorizedOrgId;
    @Value("${fint.relations.default-base-url:localhost}")
    private String baseUrl;
    private final AuthenticationUtil authenticationUtil;
    private final RequestMappingHandlerMapping handlerMapping;

    public KontrollAuthorizationManager(AuthenticationUtil authenticationUtil, @Qualifier("requestMappingHandlerMapping") RequestMappingHandlerMapping handlerMapping, AuthorizationClient authorizationClient) {
        this.authenticationUtil = authenticationUtil;
        this.handlerMapping = handlerMapping;
        this.authorizationClient = authorizationClient;
    }

    private static String getRequestMethod(RequestAuthorizationContext sra) {
        log.debug("Request method {}", sra.getRequest().getMethod());
        log.debug("Request path {}", sra.getRequest().getRequestURI());
        return sra.getRequest().getMethod();
    }

    private static String getRequestPath(RequestAuthorizationContext sra) {
        log.debug("Request path {}", sra.getRequest().getRequestURI());
        return sra.getRequest().getRequestURI();
    }

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> auth, RequestAuthorizationContext requestContext) {
        return authorizeDecision(auth, requestContext);
    }

    /**
     * @deprecated Spring Security 7 invokes {@link #authorize(Supplier, RequestAuthorizationContext)}.
     */
    @Deprecated(since = "4.0", forRemoval = false)
    public AuthorizationDecision check(Supplier<Authentication> auth, RequestAuthorizationContext requestContext) {
        return authorizeDecision(auth, requestContext);
    }

    private AuthorizationDecision authorizeDecision(Supplier<? extends Authentication> auth, RequestAuthorizationContext requestContext) {
        log.debug("Checking authorization. Request URI: {}", getRequestPath(requestContext));
        if (getRequestPath(requestContext).contains("/swagger-ui") || getRequestPath(requestContext).contains("/api-docs") ||
                getRequestPath(requestContext).contains("/opabundle") || getRequestPath(requestContext).contains("/actuator") || getRequestPath(requestContext).contains("/metrics")) {
            log.debug("Swagger or api-docs, skipping authorization");
            return new AuthorizationDecision(true);
        }
        Authentication authentication = auth.get();
        if (!(authentication instanceof final JwtAuthenticationToken jwtToken)) {
            logInvalidTokenRequestData(requestContext, authentication);

            throw new AuthenticationCredentialsNotFoundException("Access denied, illegal JwtAuthenticationToken: " + authentication.getClass().getName());
        }
        try {
            HandlerExecutionChain chain = handlerMapping.getHandler(requestContext.getRequest());
            if (chain != null && chain.getHandler() instanceof HandlerMethod handlerMethod) {
                if (handlerMethod.hasMethodAnnotation(OnlyDevelopers.class)) {
                    log.info("User {} requested developer operation {} {}", jwtToken.getName(),
                            requestContext.getRequest().getMethod(), requestContext.getRequest().getRequestURI());
                    return checkIfDeveloper(jwtToken);
                }
            }
        } catch (Exception e) {
            log.warn("Could not resolve handler method", e);
        }

        String userName = getUserNameFromToken(jwtToken);
        boolean authenticated = authentication.isAuthenticated();
        log.info("User {} requested {} {}", userName,
                requestContext.getRequest().getMethod(), requestContext.getRequest().getRequestURI());
        log.debug("User {} got authentication result {}", userName, authenticated);

        if (!authenticated) {
            log.debug("User not authenticated, access denied");
            throw new InsufficientAuthenticationException("User not authenticated, access is denied");
        }

        if (!isLocalhost()) {
            if (hasAdminRole(jwtToken) && hasCorrectOrgId(jwtToken)) {
                log.debug("User has admin role, access granted");
                return new AuthorizationDecision(true);
            }

            if (!hasRoleAndAuthority(jwtToken)) {
                log.warn("Access denied, not correct role or org");
                throw new AccessDeniedException("Access is denied. Not correct org or role");
            }
        }

        boolean authorized = authorizationClient.isAuthorized(userName, getRequestMethod(requestContext), authenticationUtil.getUrl());

        if (!authorized) {
            log.debug("User not authorized, access denied");
            throw new AccessDeniedException("User not authorized, access is denied");
        }

        return new AuthorizationDecision(true);
    }

    private AuthorizationDecision checkIfDeveloper(JwtAuthenticationToken authenticationToken) {
        if (authenticationToken.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().contains(DEVELOPER_ROLE))) {
            log.debug("User is a developer, access granted");
            return new AuthorizationDecision(true);
        }
        return new AuthorizationDecision(false);
    }

    private void logInvalidTokenRequestData(RequestAuthorizationContext requestContext, Authentication authentication) {
        log.warn("Illegal jwt token: {}. Request URI: {}. Request servlet path: {}",
                authentication.getClass().getName(),
                requestContext.getRequest().getRequestURI(),
                requestContext.getRequest().getServletPath()
        );
    }

    private boolean isLocalhost() {
        log.debug("Environment is: {}", baseUrl);

        if (baseUrl.equals("localhost")) {
            log.debug("Auth: Is localhost");
            return true;
        }

        return false;
    }

    private String getUserNameFromToken(JwtAuthenticationToken jwtToken) {
        Jwt principal = (Jwt) jwtToken.getPrincipal();
        FintJwtEndUserPrincipal fintJwtEndUserPrincipal = FintJwtEndUserPrincipal.from(principal);
        return fintJwtEndUserPrincipal.getMail() != null ? fintJwtEndUserPrincipal.getMail() : "";
    }

    private boolean hasRoleAndAuthority(JwtAuthenticationToken jwtToken) {
        boolean hasRole = jwtToken.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_" + authorizedRole));
        boolean hasAuthority = hasCorrectOrgId(jwtToken);

        return hasRole && hasAuthority;
    }

    private boolean hasCorrectOrgId(JwtAuthenticationToken jwtToken) {
        return jwtToken.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ORGID_" + authorizedOrgId));
    }

    boolean hasAdminRole(JwtAuthenticationToken jwtToken) {
        boolean hasAdmin = jwtToken.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_" + adminRole));

        log.debug("Auth: Has admin role: {}", hasAdmin);

        return hasAdmin;
    }

    void setAdminRole(String adminRole) {
        this.adminRole = adminRole;
    }

    void setAuthorizedRole(String authorizedRole) {
        this.authorizedRole = authorizedRole;
    }

    void setAuthorizedOrgId(String authorizedOrgId) {
        this.authorizedOrgId = authorizedOrgId;
    }

    void setBaseUrl(String baseUrl) {
        this.baseUrl = baseUrl;
    }
}
