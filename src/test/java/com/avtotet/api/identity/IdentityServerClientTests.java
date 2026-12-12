package com.avtotet.api.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.avtotet.api.security.AuthProperties;

/** Against a stand-in identity server: what is sent, and what is made of the answers. */
class IdentityServerClientTests {

	private HttpServer server;
	private String issuer;
	private final Map<String, String> seen = new ConcurrentHashMap<>();
	private volatile String discoveryIssuer;

	@BeforeEach
	void start() throws Exception {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		issuer = "http://127.0.0.1:" + server.getAddress().getPort();
		discoveryIssuer = issuer;
		server.createContext("/.well-known/openid-configuration", exchange -> answer(exchange, 200, """
			{"issuer":"%s","userinfo_endpoint":"%s/userinfo","introspection_endpoint":"%s/introspect"}
			""".formatted(discoveryIssuer, issuer, issuer)));
		server.createContext("/userinfo", exchange -> {
			seen.put("userinfo.authorization", exchange.getRequestHeaders().getFirst("Authorization"));
			boolean good = "Bearer good-token".equals(exchange.getRequestHeaders().getFirst("Authorization"));
			answer(exchange, good ? 200 : 401, good ? "{\"sub\":\"ada\"}" : "{\"error\":\"invalid_token\"}");
		});
		server.createContext("/introspect", exchange -> {
			seen.put("introspect.authorization", exchange.getRequestHeaders().getFirst("Authorization"));
			seen.put("introspect.body", new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
			answer(exchange, 200, "{\"active\":true,\"sub\":\"ada\"}");
		});
		server.start();
	}

	@AfterEach
	void stop() {
		server.stop(0);
	}

	private static void answer(HttpExchange exchange, int status, String body) throws java.io.IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().add("Content-Type", "application/json");
		exchange.sendResponseHeaders(status, bytes.length);
		exchange.getResponseBody().write(bytes);
		exchange.close();
	}

	private IdentityServerClient client(String clientId, String secret) {
		return new IdentityServerClient(new AuthProperties(issuer, issuer + "/jwks", "http://store.test", "store-admin"),
			new IntrospectionProperties(clientId, secret));
	}

	@Test
	void userinfoCarriesThePersonsToken() {
		assertThat(client(null, null).userinfo("good-token")).containsEntry("sub", "ada");
		assertThat(seen.get("userinfo.authorization")).isEqualTo("Bearer good-token");
	}

	@Test
	void aRefusedTokenIsA401NotA502() {
		assertThatThrownBy(() -> client(null, null).userinfo("revoked"))
			.isInstanceOfSatisfying(IdentityServerException.class,
				e -> assertThat(e.getStatusCode().value()).isEqualTo(401));
	}

	@Test
	void introspectionAuthenticatesAsThisApi() {
		assertThat(client("store-api", "s3cret").introspect("some-token")).containsEntry("active", true);
		assertThat(seen.get("introspect.authorization")).isEqualTo("Basic c3RvcmUtYXBpOnMzY3JldA==");
		assertThat(seen.get("introspect.body")).isEqualTo("token=some-token&token_type_hint=access_token");
	}

	@Test
	void introspectionWithoutCredentialsSaysItIsNotSetUp() {
		assertThatThrownBy(() -> client("", "").introspect("t"))
			.isInstanceOfSatisfying(IdentityServerException.class,
				e -> assertThat(e.getStatusCode().value()).isEqualTo(501));
		assertThat(seen).doesNotContainKey("introspect.authorization");
	}

	@Test
	void anUnreachableIdentityServerIsA502() {
		server.stop(0);
		assertThatThrownBy(() -> client(null, null).discovery())
			.isInstanceOfSatisfying(IdentityServerException.class,
				e -> assertThat(e.getStatusCode().value()).isEqualTo(502));
	}

	@Test
	void aDiscoveryDocumentNamingAnotherIssuerIsRefused() {
		discoveryIssuer = "https://evil.test";
		assertThatThrownBy(() -> client(null, null).discovery())
			.isInstanceOfSatisfying(IdentityServerException.class,
				e -> assertThat(e.getStatusCode().value()).isEqualTo(502));
	}
}
