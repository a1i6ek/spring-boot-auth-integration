package com.avtotet.api.web;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

public class ApiException extends ResponseStatusException {

	public ApiException(HttpStatus status, String reason) {
		super(status, reason);
	}

	public static ApiException notFound(String what) {
		return new ApiException(HttpStatus.NOT_FOUND, what + " not found");
	}

	public static ApiException badRequest(String reason) {
		return new ApiException(HttpStatus.BAD_REQUEST, reason);
	}

	public static ApiException conflict(String reason) {
		return new ApiException(HttpStatus.CONFLICT, reason);
	}
}
