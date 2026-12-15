package no.fintlabs.opa;

import lombok.extern.slf4j.Slf4j;
import no.fintlabs.opa.model.AllowResponse;
import no.fintlabs.opa.model.MenuItem;
import no.fintlabs.opa.model.MenuItemsResponse;
import no.fintlabs.opa.model.OpaRequest;
import no.fintlabs.opa.model.RolesResponse;
import no.fintlabs.opa.model.Scope;
import no.fintlabs.opa.model.ScopesListResponse;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;


@Slf4j
@Component
public class OpaApiClient {

    private final RestClient restClient;

    public OpaApiClient(RestClient restClient) {
        this.restClient = restClient;
    }

    public List<Scope> getScopesListForUser(String user, String url) {
        log.debug("Getting scopes for user {}", user);

        Map<String, Object> request = createRequest(user, "GET", url);

        try {
            ScopesListResponse response = post("/scopeslist", request, ScopesListResponse.class);
            log.debug("Got scopes from OPA: {}", response);

            List<Scope> flattenedScopes = response.getScopes().stream()
                    .flatMap(List::stream)
                    .toList();

            Map<String, Set<String>> groupedScopes = new HashMap<>();
            for (Scope scope : flattenedScopes) {
                groupedScopes.computeIfAbsent(scope.getObjectType(), k -> new HashSet<>()).addAll(scope.getOrgUnits());
            }

            List<Scope> mergedScopes = new ArrayList<>();
            for (Map.Entry<String, Set<String>> entry : groupedScopes.entrySet()) {
                mergedScopes.add(new Scope(entry.getKey(), new ArrayList<>(entry.getValue())));
            }

            return mergedScopes;
        } catch (HttpClientErrorException e) {
            log.warn("Could not fetch scopes for user {}. Response status: {}. URL: {}", user, e.getStatusCode(), url, e);
        } catch (Exception e) {
            log.error("An error occurred while fetching scopes for user {}. URL: {}", user, url, e);
        }

        return Collections.emptyList();
    }

    public boolean hasUserAuthorization(String user, String operation, String url) {
        Map<String, Object> request = createRequest(user, operation, url);

        try {
            log.debug("Fetching authorization for user {}, operation {} and url {}", user, operation, url);
            AllowResponse allow = post("/allow", request, AllowResponse.class);

            boolean authorized = allow != null && allow.isAllow();
            log.info("Authorization decision: user={}, operation={}, path={}, allowed={}", user, operation, url, authorized);

            return authorized;
        } catch (HttpClientErrorException e) {
            log.warn("Could not fetch authorization for user {}. Response status: {}. URL: {}", user, e.getStatusCode(), url, e);
        } catch (Exception e) {
            log.error("An error occurred while fetching authorization for user {}, URL: {}", user, url, e);
        }

        return false;
    }

    public List<String> getRolesForUser(String userName, String url) {
        log.debug("Getting roles for user {}", userName);

        Map<String, Object> request = createRequest(userName, "GET", url);

        try {
            RolesResponse response = post("/roles", request, RolesResponse.class);
            log.debug("Got roles from OPA: {}", response);

            if (response != null) {
                return response.getRoles().stream()
                        .flatMap(List::stream)
                        .toList();
            }
        } catch (HttpClientErrorException e) {
            log.warn("Could not fetch roles for user {}. Response status: {}. URL: {}", userName, e.getStatusCode(), url, e);
        } catch (Exception e) {
            log.error("An error occurred while fetching roles for user {}. URL: {}", userName, url, e);
        }

        return Collections.emptyList();
    }

    public List<MenuItem> getMenuItemsForUser(String userName, String url) {
        log.debug("Getting menuitems for user {}", userName);

        Map<String, Object> request = createRequest(userName, "GET", url);

        try {
            MenuItemsResponse response = post("/menuitems", request, MenuItemsResponse.class);
            log.debug("Got menuitems from OPA: {}", response);

            if (response != null) {
                return response.getMenuItems();
            }
        } catch (HttpClientErrorException e) {
            log.warn("Could not fetch menuitems for user {}. Response status: {}. URL: {}", userName, e.getStatusCode(), url, e);
        } catch (Exception e) {
            log.error("An error occurred while fetching menuitems for user {}. URL: {}", userName, url, e);
        }

        return Collections.emptyList();
    }

    private <T> T post(String path, Map<String, Object> request, Class<T> responseType) {
        return restClient.post()
                .uri(path)
                .contentType(MediaType.APPLICATION_JSON)
                .body(request)
                .retrieve()
                .body(responseType);
    }

    private Map<String, Object> createRequest(String user, String operation, String url) {
        return Map.of("input", new OpaRequest(user, operation, url));
    }


}
