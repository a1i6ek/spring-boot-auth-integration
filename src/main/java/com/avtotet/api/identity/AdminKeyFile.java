package com.avtotet.api.identity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.ParseException;
import java.util.Map;
import java.util.Set;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.JSONObjectUtils;

/**
 * The key file the admin panel saves when it generates an application's key:
 * {@code {"client_id", "key_id", "private_key": <JWK>, "issuer", "token_endpoint"}}.
 * Checked when read, so a wrong or swapped file stops the API at start-up.
 */
record AdminKeyFile(String clientId, JWK privateKey, String issuer, String tokenEndpoint) {

	private static final Set<String> SIGNING_ALGORITHMS = Set.of("ES256", "PS256", "RS256");

	static AdminKeyFile read(Path file, String expectedIssuer) {
		Map<String, Object> json;
		try {
			json = JSONObjectUtils.parse(Files.readString(file));
		}
		catch (IOException e) {
			throw new IllegalStateException("store.admin-api.key-file (ADMIN_CLI_KEY_FILE) cannot be read: " + file, e);
		}
		catch (ParseException e) {
			throw new IllegalStateException("store.admin-api.key-file is not the JSON key file the admin panel saves: " + file);
		}

		String clientId = text(json, "client_id");
		String issuer = text(json, "issuer");
		String tokenEndpoint = text(json, "token_endpoint");
		JWK key;
		try {
			@SuppressWarnings("unchecked")
			Map<String, Object> jwk = (Map<String, Object>) json.get("private_key");
			key = JWK.parse(jwk);
		}
		catch (ParseException | ClassCastException | NullPointerException e) {
			throw new IllegalStateException("store.admin-api.key-file holds no private_key JWK: " + file);
		}

		if (!key.isPrivate()) {
			throw new IllegalStateException("store.admin-api.key-file holds a public key; it needs the private half");
		}
		if (key.getKeyID() == null || key.getAlgorithm() == null || !SIGNING_ALGORITHMS.contains(key.getAlgorithm().getName())) {
			throw new IllegalStateException("store.admin-api.key-file: the key needs a kid and an ES256, PS256 or RS256 alg");
		}
		if (!expectedIssuer.equals(issuer)) {
			// A key made at another identity server (staging, a colleague's machine) would only be refused there.
			throw new IllegalStateException("store.admin-api.key-file was made at " + issuer + ", not at " + expectedIssuer);
		}
		return new AdminKeyFile(clientId, key, issuer, tokenEndpoint);
	}

	private static String text(Map<String, Object> json, String name) {
		if (!(json.get(name) instanceof String value) || value.isBlank()) {
			throw new IllegalStateException("store.admin-api.key-file has no " + name + ": use the file the admin panel saved");
		}
		return value;
	}

	@Override
	public String toString() {
		return "AdminKeyFile[clientId=" + clientId + ", kid=" + privateKey.getKeyID() + ", issuer=" + issuer + "]";
	}
}
