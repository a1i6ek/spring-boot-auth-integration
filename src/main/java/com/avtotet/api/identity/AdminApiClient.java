package com.avtotet.api.identity;

import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.util.UriBuilder;

import com.avtotet.api.security.AuthProperties;

/**
 * The identity server's Admin API, called as {@code admin-cli} with its own tokens
 * ({@link AdminCliTokens}). Off until {@code ADMIN_CLI_KEY_FILE} is set.
 *
 * <p>The token speaks for admin-cli, not for whoever called this API: put every route that uses
 * it behind a check of who may (the examples need the store's admin role).
 */
@Component
public class AdminApiClient {

	private static final Logger log = LoggerFactory.getLogger(AdminApiClient.class);
	private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() {
	};

	private final AdminApiProperties settings;
	private final AdminCliTokens tokens; // null when off
	private final RestClient http; // null when off

	public AdminApiClient(AuthProperties auth, AdminApiProperties settings) {
		this.settings = settings;
		if (!settings.enabled()) {
			this.tokens = null;
			this.http = null;
			return;
		}
		this.tokens = new AdminCliTokens(AdminKeyFile.read(Path.of(settings.keyFile()), auth.issuer()), settings.scopes());
		this.http = RestClient.builder()
			.baseUrl(settings.url() + "/api/v1/admin")
			.requestFactory(IdentityHttp.requestFactory())
			.defaultHeader("Accept", MediaType.APPLICATION_JSON_VALUE)
			.build();
	}

	public boolean enabled() {
		return settings.enabled();
	}

	/** A page of users: {@code GET /users} (users.read). */
	public Map<String, Object> users(String search, int limit) {
		return get(uri -> uri.path("/users")
			.queryParamIfPresent("search", Optional.ofNullable(search).filter(s -> !s.isBlank()))
			.queryParam("limit", Math.clamp(limit, 1, 200))
			.build());
	}

	/** One user, with social accounts, password and two-step: {@code GET /users/:id} (users.read). */
	public Map<String, Object> user(String id) {
		return get(uri -> uri.path("/users/{id}").build(id));
	}

	/** What tokens for the user would carry: {@code GET /users/:id/roles} (users.read). */
	public Map<String, Object> rolesOf(String id) {
		return get(uri -> uri.path("/users/{id}/roles").build(id));
	}

	/** The roles a person holds now, as a new token for that application would carry them. */
	public record CurrentRoles(Set<String> roles, Set<String> globalRoles) {
	}

	/**
	 * The person's roles now: the application's (by client id) and the global ones, each with
	 * every role they include. Unlike a token's, a role taken away a moment ago is already gone.
	 */
	public CurrentRoles currentRoles(String userId, String clientId) {
		Map<String, Object> answer = rolesOf(userId);
		Set<String> application = Set.of();
		if (answer.get("applications") instanceof List<?> applications) {
			for (Object entry : applications) {
				if (entry instanceof Map<?, ?> app && clientId != null && clientId.equals(app.get("client_id"))) {
					application = effectiveRoles(app);
				}
			}
		}
		return new CurrentRoles(application, effectiveRoles(answer.get("global")));
	}

	/**
	 * Asks for a token once the API is up, so a stale key or missing API access shows in the log
	 * at start rather than at the first call. A warning, not a failure: the identity server may
	 * simply not be up yet.
	 */
	@EventListener(ApplicationReadyEvent.class)
	void checkAtStartUp() {
		if (!enabled()) {
			log.info("Admin API off: set ADMIN_CLI_KEY_FILE to call it as admin-cli");
			return;
		}
		try {
			tokens.current();
			log.info("Admin API at {} as admin-cli: got a token (key {}, {})", settings.url(), tokens.keyId(), settings.scopes());
		}
		catch (IdentityServerException e) {
			log.warn("admin-cli could not get an Admin API token: {}", e.getReason());
		}
	}

	private Map<String, Object> get(Function<UriBuilder, URI> uri) {
		if (!enabled()) {
			throw new IdentityServerException(501, "the Admin API is not set up: set ADMIN_CLI_KEY_FILE to admin-cli's key file");
		}
		try {
			return send(uri);
		}
		catch (TokenRefused e) {
			// Revoked, or the key or its permissions changed: forget the token and ask once more.
			tokens.forget();
			return send(uri);
		}
		catch (RestClientException e) {
			throw new IdentityServerException(502, "the Admin API could not be reached");
		}
	}

	private Map<String, Object> send(Function<UriBuilder, URI> uri) {
		Map<String, Object> answer = http.get()
			.uri(uri)
			.headers(headers -> headers.setBearerAuth(tokens.current()))
			.retrieve()
			.onStatus(status -> status.value() == 401, (request, response) -> {
				throw new TokenRefused();
			})
			.onStatus(HttpStatusCode::isError, (request, response) -> {
				int status = response.getStatusCode().value();
				// A 403 is admin-cli's missing permission, not the caller's: a setup problem upstream.
				throw new IdentityServerException(status == 404 ? 404 : 502,
					status == 403 ? "admin-cli is not allowed this: give it the permission under API access"
						: status == 404 ? "not found" : "the Admin API answered " + status);
			})
			.body(JSON);
		return answer == null ? Map.of() : answer;
	}

	private static Set<String> effectiveRoles(Object scope) {
		if (!(scope instanceof Map<?, ?> map) || !(map.get("effective_roles") instanceof List<?> names)) {
			return Set.of();
		}
		return names.stream().filter(String.class::isInstance).map(String.class::cast)
			.collect(Collectors.toUnmodifiableSet());
	}

	private static final class TokenRefused extends RuntimeException {
		TokenRefused() {
			super("the Admin API refused admin-cli's token", null, false, false);
		}
	}
}
