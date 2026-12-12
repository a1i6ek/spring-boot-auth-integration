package com.avtotet.api.identity;

import java.time.Duration;

import org.springframework.http.client.SimpleClientHttpRequestFactory;

/** How this API talks to the identity server, for every client in this package. */
final class IdentityHttp {

	private IdentityHttp() {
	}

	/**
	 * HTTP/1.1 (HttpURLConnection): the JDK HttpClient asks plain http to upgrade to HTTP/2, which
	 * some development servers never answer. Short timeouts: a slow identity server should fail
	 * the request, not hold its thread.
	 */
	static SimpleClientHttpRequestFactory requestFactory() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(Duration.ofSeconds(2));
		factory.setReadTimeout(Duration.ofSeconds(5));
		return factory;
	}
}
