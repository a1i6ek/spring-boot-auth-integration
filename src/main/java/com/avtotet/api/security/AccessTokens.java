package com.avtotet.api.security;

import java.net.MalformedURLException;
import java.net.URI;
import java.util.Set;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;

import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * How an access token is checked, all locally (RFC 9068), before any controller runs:
 *
 * <ol>
 * <li>its header says {@code typ: at+jwt}, so an ID token is never taken for an access token;</li>
 * <li>it is signed RS256, PS256 or ES256 by one of the issuer's keys (never {@code none} or a shared secret);</li>
 * <li>{@code iss} is the issuer, {@code aud} names this API, and {@code exp}/{@code iat} are current
 *     (60 s of clock skew allowed).</li>
 * </ol>
 *
 * Scopes and roles are checked per route afterwards ({@link Authorize}, {@link TokenAuthorities}).
 */
public final class AccessTokens {

	static final Set<SignatureAlgorithm> SIGNING_ALGORITHMS =
		Set.of(SignatureAlgorithm.RS256, SignatureAlgorithm.PS256, SignatureAlgorithm.ES256);

	private static final int TIMEOUT_MS = 2_000;
	private static final int MAX_KEY_SET_BYTES = 64 * 1024;

	private AccessTokens() {
	}

	public static JwtDecoder decoder(AuthProperties auth) {
		NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(signingKeys(auth.jwksUri()))
			.jwsAlgorithms(algorithms -> algorithms.addAll(SIGNING_ALGORITHMS))
			.jwtProcessorCustomizer(processor -> processor
				.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt"))))
			.build();
		decoder.setJwtValidator(validator(auth));
		return decoder;
	}

	/** The claim checks: typ at+jwt, this issuer, this API in aud, exp and iat. */
	public static OAuth2TokenValidator<Jwt> validator(AuthProperties auth) {
		return JwtValidators.createAtJwtValidator()
			.issuer(auth.issuer())
			.audience(auth.audience())
			.build();
	}

	/**
	 * The issuer's keys: fetched over HTTP/1.1 with short timeouts and a size limit, cached,
	 * refreshed before they expire, refetched at most every 30 s for a key id not yet seen (key
	 * rotation), and retried once. HTTP/1.1 because the JDK client asks plain http to upgrade to
	 * HTTP/2, which some development servers never answer.
	 */
	private static JWKSource<SecurityContext> signingKeys(String jwksUri) {
		try {
			return JWKSourceBuilder
				.<SecurityContext>create(URI.create(jwksUri).toURL(),
					new DefaultResourceRetriever(TIMEOUT_MS, TIMEOUT_MS, MAX_KEY_SET_BYTES))
				.retrying(true)
				.build();
		}
		catch (MalformedURLException e) {
			throw new IllegalArgumentException("store.auth.jwks-uri is not a URL: " + jwksUri, e);
		}
	}
}
