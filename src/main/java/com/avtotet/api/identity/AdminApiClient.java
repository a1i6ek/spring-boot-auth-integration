package com.avtotet.api.identity;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriBuilder;

import com.avtotet.api.security.AuthProperties;

/**
 * The identity server's Admin API, called as {@code admin-cli}: a machine application that gets
 * its own tokens ({@code client_credentials}), proving itself with a JWT signed by its private
 * key ({@code private_key_jwt}). Tokens last at most 15 minutes; Spring Security's client keeps
 * the current one and asks for the next a minute before it runs out.
 *
 * <p>The token speaks for admin-cli, not for whoever called this API: put every route that uses
 * it behind a check of who may (the examples need the store's admin role).
 */
@Component
public class AdminApiClient {

	private static final Logger log = LoggerFactory.getLogger(AdminApiClient.class);

	private static final String REGISTRATION = "admin-cli";
	private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() {
	};

	private final AdminApiProperties settings;
	private final AuthorizedClientServiceOAuth2AuthorizedClientManager tokens;
	private final InMemoryOAuth2AuthorizedClientService cache;
	private final RestClient http;
	private final String keyId;

	public AdminApiClient(AuthProperties auth, AdminApiProperties settings) {
		this.settings = settings;
		if (!settings.enabled()) {
			this.tokens = null;
			this.cache = null;
			this.http = null;
			this.keyId = null;
			return;
		}

		AdminKeyFile key = AdminKeyFile.read(Path.of(settings.keyFile()), auth.issuer());
		this.keyId = key.privateKey().getKeyID();
		ClientRegistration registration = ClientRegistration.withRegistrationId(REGISTRATION)
			.clientId(key.clientId())
			.clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
			.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
			.tokenUri(key.tokenEndpoint())
			.scope(settings.scopes())
			.build();
		var registrations = new InMemoryClientRegistrationRepository(registration);
		this.cache = new InMemoryOAuth2AuthorizedClientService(registrations);

		var tokenClient = new RestClientClientCredentialsTokenResponseClient();
		tokenClient.setRestClient(tokenEndpointClient());
		var assertion = new NimbusJwtClientAuthenticationParametersConverter<OAuth2ClientCredentialsGrantRequest>(
			(Function<ClientRegistration, com.nimbusds.jose.jwk.JWK>) ignored -> key.privateKey());
		// The identity server takes an assertion addressed to the issuer, not to its token endpoint.
		assertion.setJwtClientAssertionCustomizer(context -> context.getClaims().audience(List.of(key.issuer())));
		tokenClient.addParametersConverter(assertion);
		tokenClient.addParametersConverter(request -> {
			MultiValueMap<String, String> resource = new LinkedMultiValueMap<>();
			resource.add("resource", AdminApiProperties.RESOURCE); // tokens are for one API (RFC 8707)
			return resource;
		});

		this.tokens = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, cache);
		this.tokens.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
			.clientCredentials(credentials -> credentials
				.accessTokenResponseClient(tokenClient)
				.clockSkew(Duration.ofSeconds(60)))
			.build());

		this.http = RestClient.builder()
			.baseUrl(settings.url() + "/api/v1/admin")
			.requestFactory(requestFactory())
			.defaultHeader("Accept", MediaType.APPLICATION_JSON_VALUE)
			.build();
	}

	public boolean enabled() {
		return settings.enabled();
	}

	/** The permissions asked for, as configured. */
	public List<String> scopes() {
		return settings.scopes();
	}

	/** A page of users: {@code GET /users} (users.read). */
	public Map<String, Object> users(String search, int limit) {
		return get(uri -> uri.path("/users")
			.queryParamIfPresent("search", java.util.Optional.ofNullable(search).filter(s -> !s.isBlank()))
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
	public record CurrentRoles(java.util.Set<String> roles, java.util.Set<String> globalRoles) {
	}

	/**
	 * The person's roles now: the application's (by client id) and the global ones, each with
	 * every role they include. Unlike a token's, a role taken away a moment ago is already gone.
	 */
	public CurrentRoles currentRoles(String userId, String clientId) {
		Map<String, Object> answer = rolesOf(userId);
		java.util.Set<String> global = effective(answer.get("global"));
		java.util.Set<String> application = java.util.Set.of();
		if (answer.get("applications") instanceof List<?> applications) {
			for (Object entry : applications) {
				if (entry instanceof Map<?, ?> app && clientId != null && clientId.equals(app.get("client_id"))) {
					application = effective(app);
				}
			}
		}
		return new CurrentRoles(application, global);
	}

	private static java.util.Set<String> effective(Object scope) {
		if (!(scope instanceof Map<?, ?> map) || !(map.get("effective_roles") instanceof List<?> names)) {
			return java.util.Set.of();
		}
		return names.stream().filter(String.class::isInstance).map(String.class::cast)
			.collect(java.util.stream.Collectors.toUnmodifiableSet());
	}

	private Map<String, Object> get(Function<UriBuilder, java.net.URI> uri) {
		if (!enabled()) {
			throw new IdentityServerException(501,
				"the Admin API is not set up: set ADMIN_CLI_KEY_FILE to admin-cli's key file");
		}
		try {
			Map<String, Object> answer = send(uri);
			return answer == null ? Map.of() : answer;
		}
		catch (TokenRefused e) {
			// Revoked, or the key or its permissions changed: forget the token and ask once more.
			cache.removeAuthorizedClient(REGISTRATION, REGISTRATION);
			return send(uri);
		}
		catch (RestClientException e) {
			throw new IdentityServerException(502, "the Admin API could not be reached");
		}
	}

	private Map<String, Object> send(Function<UriBuilder, java.net.URI> uri) {
		return http.get()
			.uri(uri)
			.headers(headers -> headers.setBearerAuth(accessToken()))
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
	}

	private String accessToken() {
		OAuth2AuthorizedClient client;
		try {
			client = tokens.authorize(OAuth2AuthorizeRequest.withClientRegistrationId(REGISTRATION)
				.principal(REGISTRATION) // the token is admin-cli's own, whoever triggered the call
				.build());
		}
		catch (RuntimeException e) {
			throw new IdentityServerException(502, whyNoToken(e));
		}
		if (client == null) throw new IdentityServerException(502, "admin-cli could not get a token");
		return client.getAccessToken().getTokenValue();
	}

	/**
	 * Asks for a token once the API is up, so a stale key or missing API access shows in the log
	 * at start rather than at the first call. A warning, not a failure: the identity server may
	 * simply not be up yet.
	 */
	@EventListener(ApplicationReadyEvent.class)
	void checkAtStartUp() {
		if (!enabled()) return;
		try {
			accessToken();
			log.info("admin-cli got an Admin API token (key {}, {})", keyId, settings.scopes());
		}
		catch (IdentityServerException e) {
			log.warn("admin-cli could not get an Admin API token: {}", e.getReason());
		}
	}

	/** What the identity server said, in terms of what to change in the admin panel. */
	private String whyNoToken(RuntimeException e) {
		if (e instanceof OAuth2AuthorizationException refused) {
			OAuth2Error error = withStatus(refused);
			String said = error.getDescription() == null ? error.getErrorCode() : error.getErrorCode() + ": " + error.getDescription();
			return switch (error.getErrorCode()) {
				case "invalid_client" -> "the identity server does not accept admin-cli's key " + keyId
					+ " (" + said + "). It was probably replaced in the panel: generate a new key and use the file it saves.";
				case "invalid_scope", "invalid_target", "unauthorized_client", "access_denied" ->
					"admin-cli is not allowed " + settings.scopes() + " of the Admin API (" + said
						+ "). Give it them under API access → Admin API.";
				default -> "the identity server refused admin-cli a token (" + said + ")";
			};
		}
		return "admin-cli could not reach the identity server for a token";
	}

	/**
	 * The token endpoint's error. Over HTTP/1.1 the JDK drops a 401's body, so Spring reports
	 * invalid_token_response; the status still says what happened: 401 is the client's proof.
	 */
	private static OAuth2Error withStatus(OAuth2AuthorizationException refused) {
		OAuth2Error error = refused.getError();
		if (!"invalid_token_response".equals(error.getErrorCode())) return error;
		for (Throwable cause = refused.getCause(); cause != null; cause = cause.getCause()) {
			if (cause instanceof RestClientResponseException response && response.getStatusCode().value() == 401) {
				return new OAuth2Error("invalid_client", "401 from the token endpoint", null);
			}
		}
		return error;
	}

	private static final class TokenRefused extends RuntimeException {
		TokenRefused() {
			super("the Admin API refused admin-cli's token", null, false, false);
		}
	}

	/** HTTP/1.1, short timeouts: see IdentityServerClient. */
	private static SimpleClientHttpRequestFactory requestFactory() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(Duration.ofSeconds(2));
		factory.setReadTimeout(Duration.ofSeconds(5));
		return factory;
	}

	/** What Spring Security's token client needs: form out, token answer in, OAuth errors read. */
	private static RestClient tokenEndpointClient() {
		return RestClient.builder()
			.requestFactory(requestFactory())
			.configureMessageConverters(converters -> converters
				.addCustomConverter(new FormHttpMessageConverter())
				.addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
			.defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
			.build();
	}
}
