package com.avtotet.api.identity;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * This API's own credentials at the identity server, for token introspection (RFC 7662). Leave
 * them empty to go without: a JWT access token is checked locally anyway. To use it, register
 * the API as a confidential client and list it as an introspector of the API in the admin panel.
 */
@ConfigurationProperties("store.auth.introspection")
public record IntrospectionProperties(String clientId, String clientSecret) {

	public boolean configured() {
		return clientId != null && !clientId.isBlank() && clientSecret != null && !clientSecret.isBlank();
	}
}
