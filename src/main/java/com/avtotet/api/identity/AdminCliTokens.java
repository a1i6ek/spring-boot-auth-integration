package com.avtotet.api.identity;

import java.time.Duration;
import java.util.List;

import com.nimbusds.jose.jwk.JWK;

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
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * admin-cli's own access tokens for the Admin API: {@code client_credentials}, proved by a JWT
 * signed with its private key ({@code private_key_jwt}, addressed to the issuer), for
 * {@code resource=urn:id:admin-api} and only the configured scopes. Spring Security's OAuth 2
 * client keeps the current token and asks for the next a minute before it runs out.
 */
final class AdminCliTokens {

	private static final String REGISTRATION = "admin-cli";

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager manager;
	private final InMemoryOAuth2AuthorizedClientService cache;
	private final String keyId;
	private final List<String> scopes;

	AdminCliTokens(AdminKeyFile key, List<String> scopes) {
		this.keyId = key.privateKey().getKeyID();
		this.scopes = scopes;

		ClientRegistration registration = ClientRegistration.withRegistrationId(REGISTRATION)
			.clientId(key.clientId())
			.clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
			.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
			.tokenUri(key.tokenEndpoint())
			.scope(scopes)
			.build();
		var registrations = new InMemoryClientRegistrationRepository(registration);
		this.cache = new InMemoryOAuth2AuthorizedClientService(registrations);

		var assertion = new NimbusJwtClientAuthenticationParametersConverter<OAuth2ClientCredentialsGrantRequest>(
			(ClientRegistration ignored) -> (JWK) key.privateKey());
		// The identity server takes an assertion addressed to the issuer, not to its token endpoint.
		assertion.setJwtClientAssertionCustomizer(context -> context.getClaims().audience(List.of(key.issuer())));

		var tokenClient = new RestClientClientCredentialsTokenResponseClient();
		tokenClient.setRestClient(tokenEndpointClient());
		tokenClient.addParametersConverter(assertion);
		tokenClient.addParametersConverter(request -> {
			MultiValueMap<String, String> resource = new LinkedMultiValueMap<>();
			resource.add("resource", AdminApiProperties.RESOURCE); // a token is for one API (RFC 8707)
			return resource;
		});

		this.manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, cache);
		this.manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
			.clientCredentials(credentials -> credentials
				.accessTokenResponseClient(tokenClient)
				.clockSkew(Duration.ofSeconds(60)))
			.build());
	}

	String keyId() {
		return keyId;
	}

	/** The current token, asking for a new one when it is about to run out; 502 with the reason if refused. */
	String current() {
		OAuth2AuthorizedClient client;
		try {
			client = manager.authorize(OAuth2AuthorizeRequest.withClientRegistrationId(REGISTRATION)
				.principal(REGISTRATION) // the token is admin-cli's own, whoever triggered the call
				.build());
		}
		catch (RuntimeException e) {
			throw new IdentityServerException(502, whyNoToken(e));
		}
		if (client == null) throw new IdentityServerException(502, "admin-cli could not get a token");
		return client.getAccessToken().getTokenValue();
	}

	/** Drops the current token, so the next call asks for a new one (after a 401). */
	void forget() {
		cache.removeAuthorizedClient(REGISTRATION, REGISTRATION);
	}

	/** What the identity server said, in terms of what to change in the admin panel. */
	private String whyNoToken(RuntimeException e) {
		if (!(e instanceof OAuth2AuthorizationException refused)) {
			return "admin-cli could not reach the identity server for a token";
		}
		OAuth2Error error = withStatus(refused);
		String said = error.getDescription() == null ? error.getErrorCode() : error.getErrorCode() + ": " + error.getDescription();
		return switch (error.getErrorCode()) {
			case "invalid_client" -> "the identity server does not accept admin-cli's key " + keyId
				+ " (" + said + "). It was probably replaced in the panel: generate a new key and use the file it saves.";
			case "invalid_scope", "invalid_target", "unauthorized_client", "access_denied" ->
				"admin-cli is not allowed " + scopes + " of the Admin API (" + said + "). Give it them under API access → Admin API.";
			default -> "the identity server refused admin-cli a token (" + said + ")";
		};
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

	/** What Spring Security's token client needs: form out, token answer in, OAuth errors read. */
	private static RestClient tokenEndpointClient() {
		return RestClient.builder()
			.requestFactory(IdentityHttp.requestFactory())
			.configureMessageConverters(converters -> converters
				.addCustomConverter(new FormHttpMessageConverter())
				.addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
			.defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
			.build();
	}
}
