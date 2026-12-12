package com.avtotet.api.security;

import java.net.URI;
import java.util.Set;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Everything the API needs to know about the identity server, under {@code store.auth} in
 * application.properties. Checked once, at start-up: a mistake here stops the API with a message
 * saying what to fix, rather than turning every request into a 401.
 *
 * @param issuer        the identity server, exactly as its tokens' {@code iss} (no trailing slash)
 * @param audience      this API's identifier, as registered under APIs; tokens must name it in {@code aud}
 * @param jwksUri       where the issuer's signing keys are; by default {@code issuer/.well-known/jwks.json}
 * @param adminRole     the application role allowed to manage the catalogue
 * @param introspection this API's own credentials, only for asking whether a token is still live
 */
@ConfigurationProperties("store.auth")
public record AuthProperties(
	String issuer,
	String audience,
	String jwksUri,
	@DefaultValue("store-admin") String adminRole,
	@DefaultValue Introspection introspection) {

	/** Hosts where plain http is allowed: this machine only. */
	private static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

	public AuthProperties {
		issuer = checkUrl("store.auth.issuer (ISSUER)", issuer);
		if (issuer.endsWith("/") || URI.create(issuer).getRawQuery() != null) {
			throw new IllegalArgumentException(
				"store.auth.issuer (ISSUER) must be the issuer exactly as in its tokens, with no trailing slash or query: " + issuer);
		}
		if (missing(audience)) {
			throw new IllegalArgumentException(
				"store.auth.audience (API_RESOURCE) is required: this API's identifier, as registered under APIs");
		}
		jwksUri = jwksUri == null || jwksUri.isBlank()
			? issuer + "/.well-known/jwks.json"
			: checkUrl("store.auth.jwks-uri (JWKS_URI)", jwksUri);
		if (adminRole == null || adminRole.isBlank()) {
			throw new IllegalArgumentException("store.auth.admin-role (ADMIN_ROLE) must not be empty");
		}
		if (introspection == null) introspection = new Introspection(null, null);
	}

	/** The usual settings: keys at the issuer, the default admin role, no introspection. */
	public static AuthProperties of(String issuer, String audience) {
		return new AuthProperties(issuer, audience, null, "store-admin", null);
	}

	/**
	 * Optional: to introspect tokens (RFC 7662), register this API as a confidential client and
	 * list it as an introspector of the API in the admin panel. Both values, or neither.
	 */
	public record Introspection(String clientId, String clientSecret) {

		public Introspection {
			boolean hasId = clientId != null && !clientId.isBlank();
			boolean hasSecret = clientSecret != null && !clientSecret.isBlank();
			if (hasId != hasSecret) {
				throw new IllegalArgumentException("store.auth.introspection needs both client-id and client-secret, or neither "
					+ "(INTROSPECTION_CLIENT_ID, INTROSPECTION_CLIENT_SECRET)");
			}
		}

		public boolean enabled() {
			return clientId != null && !clientId.isBlank();
		}

		@Override
		public String toString() {
			// Never the secret: properties end up in logs and actuator output.
			return "Introspection[clientId=" + clientId + ", clientSecret=" + (enabled() ? "***" : "") + "]";
		}
	}

	/** Unset, or an environment variable that was never set (application-prod.properties has no defaults). */
	public static boolean missing(String value) {
		return value == null || value.isBlank() || value.startsWith("${");
	}

	/** An absolute http(s) URL; https unless it is on this machine, so nothing can be swapped in transit. */
	public static String checkUrl(String name, String value) {
		if (missing(value)) {
			throw new IllegalArgumentException(name + " is required");
		}
		URI uri;
		try {
			uri = URI.create(value.trim());
		}
		catch (IllegalArgumentException e) {
			throw new IllegalArgumentException(name + " is not a URL: " + value);
		}
		String scheme = uri.getScheme();
		if (uri.getHost() == null || !("https".equals(scheme) || "http".equals(scheme))) {
			throw new IllegalArgumentException(name + " must be an absolute http(s) URL: " + value);
		}
		if ("http".equals(scheme) && !LOOPBACK.contains(uri.getHost())) {
			throw new IllegalArgumentException(name + " must use https (plain http only on localhost): " + value);
		}
		return value.trim();
	}
}
