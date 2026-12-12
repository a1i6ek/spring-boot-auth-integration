package com.avtotet.api.identity;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** The identity server refused or failed a call: 401, 404 and 501 pass through, anything else is 502. */
public class IdentityServerException extends ResponseStatusException {

	public IdentityServerException(int status, String reason) {
		super(status == 401 || status == 404 || status == 501 ? HttpStatus.valueOf(status) : HttpStatus.BAD_GATEWAY, reason);
	}
}
