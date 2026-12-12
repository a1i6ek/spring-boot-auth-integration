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
		Path where = file.toAbsolutePath().normalize();
		if (!Files.isRegularFile(where)) {
			throw new AdminKeyFileException("ADMIN_CLI_KEY_FILE names " + file + ", but there is no file at " + where
				+ " (the API runs in " + Path.of("").toAbsolutePath() + ")");
		}
		Map<String, Object> json;
		try {
			json = JSONObjectUtils.parse(Files.readString(where));
		}
		catch (IOException e) {
			throw new AdminKeyFileException(where + " cannot be read: " + e.getMessage(),
				"Let the user the API runs as read it (chmod 600, owned by that user).");
		}
		catch (ParseException e) {
			throw new AdminKeyFileException(where + " is not the JSON key file the admin panel saves");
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
			throw new AdminKeyFileException(where + " holds no private_key: use the file the admin panel saved");
		}

		if (!key.isPrivate()) {
			throw new AdminKeyFileException(where + " holds a public key; the API needs the private half the panel saved");
		}
		if (key.getKeyID() == null || key.getAlgorithm() == null || !SIGNING_ALGORITHMS.contains(key.getAlgorithm().getName())) {
			throw new AdminKeyFileException(where + ": the key needs a kid and an ES256, PS256 or RS256 alg");
		}
		if (!expectedIssuer.equals(issuer)) {
			// A key made at another identity server (staging, a colleague's machine) would only be refused there.
			throw new AdminKeyFileException(where + " was made at " + issuer + ", not at " + expectedIssuer,
				"Use a key generated in this identity server's admin panel (" + expectedIssuer + "), or set ISSUER to the one it was made at.");
		}
		return new AdminKeyFile(clientId, key, issuer, tokenEndpoint);
	}

	private static String text(Map<String, Object> json, String name) {
		if (!(json.get(name) instanceof String value) || value.isBlank()) {
			throw new AdminKeyFileException("the key file has no " + name + ": use the file the admin panel saved");
		}
		return value;
	}

	@Override
	public String toString() {
		return "AdminKeyFile[clientId=" + clientId + ", kid=" + privateKey.getKeyID() + ", issuer=" + issuer + "]";
	}
}
