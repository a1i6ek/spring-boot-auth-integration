package com.avtotet.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/** The decoder the API runs, against keys served over HTTP as an identity server serves them. */
class JwtDecoderTests {

	private static final String ISSUER = "http://id.test";
	private static final String AUDIENCE = "http://store.test";

	private static HttpServer server;
	private static RSAKey signingKey;
	private static RSAKey strangerKey;
	private static JwtDecoder decoder;

	@BeforeAll
	static void serveKeys() throws Exception {
		signingKey = new RSAKeyGenerator(2048).keyID("k-1").generate();
		strangerKey = new RSAKeyGenerator(2048).keyID("k-1").generate();
		byte[] jwks = new JWKSet(signingKey.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);

		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/jwks", exchange -> {
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, jwks.length);
			exchange.getResponseBody().write(jwks);
			exchange.close();
		});
		server.start();

		String jwksUri = "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks";
		decoder = new SecurityConfig().jwtDecoder(new AuthProperties(ISSUER, jwksUri, AUDIENCE, "store-admin"));
	}

	@AfterAll
	static void stop() {
		server.stop(0);
	}

	private static JWTClaimsSet.Builder claims() {
		Instant now = Instant.now();
		return new JWTClaimsSet.Builder()
			.issuer(ISSUER)
			.audience(List.of(AUDIENCE))
			.subject("ada")
			.claim("client_id", "store-web")
			.claim("scope", "store.read")
			.jwtID(UUID.randomUUID().toString())
			.issueTime(Date.from(now.minusSeconds(5)))
			.expirationTime(Date.from(now.plusSeconds(300)));
	}

	private static String token(String typ, RSAKey key, Consumer<JWTClaimsSet.Builder> change) throws JOSEException {
		JWTClaimsSet.Builder builder = claims();
		change.accept(builder);
		JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID());
		if (typ != null) header.type(new JOSEObjectType(typ));
		SignedJWT jwt = new SignedJWT(header.build(), builder.build());
		jwt.sign(new RSASSASigner(key));
		return jwt.serialize();
	}

	@Test
	void acceptsAnAccessTokenFromTheIssuerForThisApi() throws Exception {
		var jwt = decoder.decode(token("at+jwt", signingKey, c -> { }));
		assertThat(jwt.getSubject()).isEqualTo("ada");
		assertThat(jwt.getClaimAsString("scope")).isEqualTo("store.read");
	}

	record Refused(String name, String token) {
		@Override
		public String toString() {
			return name;
		}
	}

	static List<Refused> refused() throws Exception {
		String hs256;
		{
			JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256).type(new JOSEObjectType("at+jwt")).build();
			SignedJWT jwt = new SignedJWT(header, claims().build());
			jwt.sign(new MACSigner("a-shared-secret-of-at-least-256-bits!!".getBytes(StandardCharsets.UTF_8)));
			hs256 = jwt.serialize();
		}
		return List.of(
			new Refused("an ID token (typ JWT)", token("JWT", signingKey, c -> { })),
			new Refused("a token with no typ", token(null, signingKey, c -> { })),
			new Refused("signed by another key with the same kid", token("at+jwt", strangerKey, c -> { })),
			new Refused("from another issuer", token("at+jwt", signingKey, c -> c.issuer("http://evil.test"))),
			new Refused("for another API", token("at+jwt", signingKey, c -> c.audience("http://other.test"))),
			new Refused("expired", token("at+jwt", signingKey, c -> c
				.issueTime(Date.from(Instant.now().minusSeconds(900)))
				.expirationTime(Date.from(Instant.now().minusSeconds(600))))),
			new Refused("signed with a shared secret (HS256)", hs256),
			new Refused("unsigned (alg none)", new PlainJWT(claims().build()).serialize()),
			new Refused("not a JWT at all", "not-a-token"));
	}

	@ParameterizedTest(name = "refuses {0}")
	@MethodSource("refused")
	void refuses(Refused refused) {
		assertThatThrownBy(() -> decoder.decode(refused.token())).isInstanceOf(JwtException.class);
	}
}
