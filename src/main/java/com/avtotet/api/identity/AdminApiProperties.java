package com.avtotet.api.identity;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import com.avtotet.api.security.AuthProperties;

/**
 * Calling the identity server's Admin API as the built-in {@code admin-cli} application, under
 * {@code store.admin-api}. Off until {@code key-file} is set.
 *
 * @param url     the admin panel's address; the Admin API answers under {@code /api/v1/admin}
 * @param keyFile the key file the panel saved when you generated admin-cli's key (Credentials →
 *                Generate a new key). Keep it out of git; never paste the private key anywhere.
 * @param scopes  the Admin API permissions to ask for: only what this API uses
 */
@ConfigurationProperties("store.admin-api")
public record AdminApiProperties(
	@DefaultValue("http://localhost:5175") String url,
	String keyFile,
	@DefaultValue("users.read") List<String> scopes) {

	/** The Admin API's identifier: tokens are asked for this resource. */
	public static final String RESOURCE = "urn:id:admin-api";

	public AdminApiProperties {
		if (!AuthProperties.missing(keyFile)) {
			url = AuthProperties.checkUrl("store.admin-api.url (ADMIN_API_URL)", url);
			if (url.endsWith("/")) url = url.substring(0, url.length() - 1);
			if (scopes == null || scopes.isEmpty()) {
				throw new IllegalArgumentException("store.admin-api.scopes (ADMIN_API_SCOPES) must name at least one permission");
			}
		}
	}

	public boolean enabled() {
		return !AuthProperties.missing(keyFile);
	}
}
