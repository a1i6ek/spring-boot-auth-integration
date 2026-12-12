package com.avtotet.api.identity;

import java.time.Duration;
import java.util.Map;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import com.avtotet.api.security.AuthProperties;

/**
 * Calls to the identity server, at the endpoints its discovery document names. Access tokens are
 * checked locally (SecurityConfig): these are for what a JWT cannot tell, such as whether a token
 * was revoked a moment ago (introspection) or the person's current profile (userinfo).
 */
@Component
public class IdentityServerClient {

	private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() {
	};

	private final RestClient http;
	private final AuthProperties auth;
	private final IntrospectionProperties introspection;
	private volatile Map<String, Object> discovery;

	public IdentityServerClient(AuthProperties auth, IntrospectionProperties introspection) {
		this.auth = auth;
		this.introspection = introspection;
		// HTTP/1.1 (HttpURLConnection): the JDK client asks plain http to upgrade to HTTP/2, which
		// some development servers never answer. Short timeouts: a slow identity server should
		// fail this request, not hold its thread.
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(Duration.ofSeconds(2));
		factory.setReadTimeout(Duration.ofSeconds(5));
		this.http = RestClient.builder()
			.requestFactory(factory)
			.defaultHeader("Accept", MediaType.APPLICATION_JSON_VALUE)
			.build();
	}

	/** The discovery document, fetched once; refused unless it names the configured issuer. */
	public Map<String, Object> discovery() {
		Map<String, Object> found = discovery;
		if (found == null) {
			found = get(auth.issuer() + "/.well-known/openid-configuration", null);
			if (!auth.issuer().equals(found.get("issuer"))) {
				throw new IdentityServerException(502, "discovery names issuer " + found.get("issuer"));
			}
			discovery = found;
		}
		return found;
	}

	/** The person's profile (OpenID Connect userinfo), with their own access token. */
	public Map<String, Object> userinfo(String accessToken) {
		return get(endpoint("userinfo_endpoint"), accessToken);
	}

	/** Whether the identity server still considers the token live (RFC 7662), as this API. */
	public Map<String, Object> introspect(String token) {
		return call("introspection", () -> introspectAt(endpoint("introspection_endpoint"), token));
	}

	private Map<String, Object> introspectAt(String url, String token) {
		if (!introspection.configured()) {
			throw new IdentityServerException(501,
				"introspection is not set up: set store.auth.introspection.client-id and client-secret");
		}
		var form = new LinkedMultiValueMap<String, String>();
		form.add("token", token);
		form.add("token_type_hint", "access_token");
		return http.post()
			.uri(url)
			.headers(headers -> headers.setBasicAuth(introspection.clientId(), introspection.clientSecret()))
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body(form)
			.retrieve()
			.onStatus(HttpStatusCode::isError, (request, response) -> {
				throw new IdentityServerException(response.getStatusCode().value(), "introspection refused");
			})
			.body(JSON);
	}

	/** The issuer's public signing keys, as served. */
	public Map<String, Object> keys() {
		return get(auth.jwksUri(), null);
	}

	private String endpoint(String name) {
		Object url = discovery().get(name);
		if (!(url instanceof String value)) {
			throw new IdentityServerException(502, "the identity server names no " + name);
		}
		return value;
	}

	private Map<String, Object> get(String url, String bearer) {
		return call(url, () -> http.get()
			.uri(url)
			.headers(headers -> {
				if (bearer != null) headers.setBearerAuth(bearer);
			})
			.retrieve()
			.onStatus(HttpStatusCode::isError, (request, response) -> {
				throw new IdentityServerException(response.getStatusCode().value(),
					"the identity server answered " + response.getStatusCode().value() + " for " + url);
			})
			.body(JSON));
	}

	/** Unreachable, timed out or not JSON: 502, naming what failed but not the details. */
	private static Map<String, Object> call(String what, java.util.function.Supplier<Map<String, Object>> request) {
		try {
			Map<String, Object> body = request.get();
			if (body == null) throw new IdentityServerException(502, "the identity server sent nothing for " + what);
			return body;
		}
		catch (RestClientException e) {
			throw new IdentityServerException(502, "the identity server could not be reached for " + what);
		}
	}
}
