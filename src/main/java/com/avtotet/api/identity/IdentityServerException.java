package com.avtotet.api.identity;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** The identity server refused or failed a call; answered as 502, or as what it said. */
public class IdentityServerException extends ResponseStatusException {

	public IdentityServerException(int status, String reason) {
		super(status == 401 || status == 501 ? HttpStatus.valueOf(status) : HttpStatus.BAD_GATEWAY, reason);
	}
}
