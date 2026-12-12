package com.avtotet.api.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.avtotet.api.security.AuthProperties;

/**
 * Against a stand-in identity server that checks admin-cli's token requests as the real one
 * does: private_key_jwt signed by the registered key, for the issuer, once; resource and scope.
 */
class AdminApiClientTests {

	@TempDir
	Path dir;

	private HttpServer server;
	private String issuer;
	private ECKey key;
	private final Set<String> seenJtis = ConcurrentHashMap.newKeySet();
	private final AtomicInteger tokensIssued = new AtomicInteger();
	private final Map<String, String> lastTokenRequest = new ConcurrentHashMap<>();
	private volatile String refuseToken = "";
	private volatile int adminStatus = 200;

	@BeforeEach
	void start() throws Exception {
		key = new ECKeyGenerator(Curve.P_256).keyID("k-admin").algorithm(JWSAlgorithm.ES256).generate();
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		issuer = "http://127.0.0.1:" + server.getAddress().getPort();
		server.createContext("/oauth2/token", this::token);
		server.createContext("/api/v1/admin/users", exchange -> {
			String bearer = exchange.getRequestHeaders().getFirst("Authorization");
			if (bearer == null || !bearer.startsWith("Bearer t-") || bearer.equals("Bearer " + refuseToken)) {
				answer(exchange, 401, "{\"code\":\"token_refused\"}");
				return;
			}
			if (adminStatus != 200) {
				answer(exchange, adminStatus, "{}");
				return;
			}
			if (exchange.getRequestURI().getPath().endsWith("/u-1/roles")) {
				answer(exchange, 200, """
					{"global":{"roles":["staff"],"effective_roles":["staff","employee"]},
					 "applications":[
					   {"client_id":"store-web","roles":["store-admin"],"effective_roles":["store-admin","support"]},
					   {"client_id":"other-app","roles":["owner"],"effective_roles":["owner"]}]}
					""");
				return;
			}
			answer(exchange, 200, "{\"users\":[{\"id\":\"u-1\",\"email\":\"ada@example.com\"}],\"query\":\""
				+ exchange.getRequestURI().getRawQuery() + "\",\"token\":\"" + bearer.substring(7) + "\"}");
		});
		server.start();
	}

	@AfterEach
	void stop() {
		server.stop(0);
	}

	/** What the identity server checks of a client_credentials request with private_key_jwt. */
	private void token(HttpExchange exchange) throws IOException {
		Map<String, String> form = new HashMap<>();
		for (String pair : new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).split("&")) {
			String[] kv = pair.split("=", 2);
			form.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
		}
		lastTokenRequest.clear();
		lastTokenRequest.putAll(form);
		try {
			SignedJWT assertion = SignedJWT.parse(form.get("client_assertion"));
			var claims = assertion.getJWTClaimsSet();
			boolean ok = "client_credentials".equals(form.get("grant_type"))
				&& "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".equals(form.get("client_assertion_type"))
				&& "urn:id:admin-api".equals(form.get("resource"))
				&& exchange.getRequestHeaders().getFirst("Authorization") == null // one method only
				&& "k-admin".equals(assertion.getHeader().getKeyID())
				&& assertion.verify(new ECDSAVerifier(key.toPublicJWK()))
				&& "admin-cli".equals(claims.getIssuer()) && "admin-cli".equals(claims.getSubject())
				&& claims.getAudience().equals(List.of(issuer))
				&& claims.getExpirationTime().toInstant().isBefore(Instant.now().plusSeconds(301))
				&& claims.getJWTID() != null && seenJtis.add(claims.getJWTID());
			if (!ok) {
				answer(exchange, 401, "{\"error\":\"invalid_client\"}");
				return;
			}
			if (!"users.read".equals(form.get("scope"))) {
				answer(exchange, 400, "{\"error\":\"invalid_scope\",\"error_description\":\"not allowed\"}");
				return;
			}
		}
		catch (Exception e) {
			answer(exchange, 401, "{\"error\":\"invalid_client\"}");
			return;
		}
		answer(exchange, 200, "{\"access_token\":\"t-" + tokensIssued.incrementAndGet()
			+ "\",\"token_type\":\"Bearer\",\"expires_in\":900,\"scope\":\"" + form.get("scope") + "\"}");
	}

	private static void answer(HttpExchange exchange, int status, String body) throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().add("Content-Type", "application/json");
		exchange.sendResponseHeaders(status, bytes.length);
		exchange.getResponseBody().write(bytes);
		exchange.close();
	}

	/** The file the admin panel saves when it generates a key. */
	private Path keyFile(Object privateKey, String madeAt) throws IOException {
		Path file = dir.resolve("admin-cli-key.json");
		Files.writeString(file, JSONObjectUtils.toJSONString(Map.of(
			"client_id", "admin-cli",
			"key_id", "k-admin",
			"private_key", privateKey,
			"issuer", madeAt,
			"token_endpoint", madeAt + "/oauth2/token")));
		return file;
	}

	private AdminApiClient client(Path keyFile) {
		return new AdminApiClient(AuthProperties.of(issuer, "http://store.test"),
			new AdminApiProperties(issuer, keyFile == null ? null : keyFile.toString(), List.of("users.read")));
	}

	@Test
	void getsATokenAsAdminCliAndCallsTheAdminApi() throws Exception {
		Map<String, Object> answer = client(keyFile(key.toJSONObject(), issuer)).users("ada", 5);
		assertThat(answer.get("users")).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST).hasSize(1);
		assertThat(answer.get("query")).isEqualTo("search=ada&limit=5");
		assertThat(lastTokenRequest).containsEntry("scope", "users.read").containsEntry("resource", "urn:id:admin-api");
	}

	@Test
	void keepsTheTokenUntilItRunsOut() throws Exception {
		AdminApiClient client = client(keyFile(key.toJSONObject(), issuer));
		client.users("", 10);
		client.users("", 10);
		assertThat(tokensIssued).hasValue(1);
	}

	@Test
	void aRefusedTokenIsReplacedOnce() throws Exception {
		AdminApiClient client = client(keyFile(key.toJSONObject(), issuer));
		client.users("", 10);
		refuseToken = "t-1"; // revoked at the server, say
		assertThat(client.users("", 10)).containsEntry("token", "t-2");
		assertThat(tokensIssued).hasValue(2);
	}

	@Test
	void aMissingPermissionSaysWhatToGrant() throws Exception {
		AdminApiClient client = client(keyFile(key.toJSONObject(), issuer));
		adminStatus = 403;
		assertThatThrownBy(() -> client.users("", 10))
			.isInstanceOfSatisfying(IdentityServerException.class, e -> {
				assertThat(e.getStatusCode().value()).isEqualTo(502); // admin-cli's setup, not the caller's
				assertThat(e.getReason()).contains("API access");
			});
	}

	@Test
	void aKeyTheServerDoesNotKnowGetsNoToken() throws Exception {
		ECKey stranger = new ECKeyGenerator(Curve.P_256).keyID("k-admin").algorithm(JWSAlgorithm.ES256).generate();
		assertThatThrownBy(() -> client(keyFile(stranger.toJSONObject(), issuer)).users("", 10))
			.isInstanceOfSatisfying(IdentityServerException.class, e -> {
				assertThat(e.getStatusCode().value()).isEqualTo(502);
				assertThat(e.getReason()).contains("does not accept admin-cli's key k-admin", "generate a new key");
			});
		assertThat(tokensIssued).hasValue(0);
	}

	@Test
	void aScopeNotAllowedSaysWhereToAllowIt() throws Exception {
		AdminApiClient client = new AdminApiClient(AuthProperties.of(issuer, "http://store.test"),
			new AdminApiProperties(issuer, keyFile(key.toJSONObject(), issuer).toString(), List.of("users.write")));
		assertThatThrownBy(() -> client.users("", 10))
			.isInstanceOfSatisfying(IdentityServerException.class,
				e -> assertThat(e.getReason()).contains("not allowed [users.write]", "API access → Admin API"));
	}

	@Test
	void readsWhatRolesSomeoneHoldsNowForOneApplication() throws Exception {
		var now = client(keyFile(key.toJSONObject(), issuer)).currentRoles("u-1", "store-web");
		assertThat(now.roles()).containsExactlyInAnyOrder("store-admin", "support"); // with included roles
		assertThat(now.globalRoles()).containsExactlyInAnyOrder("staff", "employee");
		var elsewhere = client(keyFile(key.toJSONObject(), issuer)).currentRoles("u-1", "no-such-app");
		assertThat(elsewhere.roles()).isEmpty(); // another application's roles never count
	}

	@Test
	void isOffWithoutAKeyFile() {
		assertThatThrownBy(() -> client(null).users("", 10))
			.isInstanceOfSatisfying(IdentityServerException.class,
				e -> assertThat(e.getStatusCode().value()).isEqualTo(501));
	}

	@Test
	void refusesAKeyFileThatIsWrongAtStartUp() throws Exception {
		assertThatThrownBy(() -> client(keyFile(key.toPublicJWK().toJSONObject(), issuer)))
			.hasMessageContaining("public key");
		assertThatThrownBy(() -> client(keyFile(key.toJSONObject(), "https://id.elsewhere.test")))
			.hasMessageContaining("was made at https://id.elsewhere.test");
		assertThatThrownBy(() -> client(dir.resolve("missing.json")))
			.isInstanceOf(AdminKeyFileException.class)
			.hasMessageContaining("there is no file at " + dir.resolve("missing.json").toAbsolutePath());
	}

	@Test
	void neverPrintsThePrivateKey() throws Exception {
		AdminKeyFile file = AdminKeyFile.read(keyFile(key.toJSONObject(), issuer), issuer);
		assertThat(file.toString()).doesNotContain(key.getD().toString()).contains("k-admin");
	}
}
