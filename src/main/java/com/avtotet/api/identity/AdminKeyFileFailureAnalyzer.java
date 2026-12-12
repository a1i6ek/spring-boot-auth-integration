package com.avtotet.api.identity;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/** Turns a key-file problem into Spring Boot's short "APPLICATION FAILED TO START" report. */
class AdminKeyFileFailureAnalyzer extends AbstractFailureAnalyzer<AdminKeyFileException> {

	@Override
	protected FailureAnalysis analyze(Throwable root, AdminKeyFileException cause) {
		return new FailureAnalysis("admin-cli's key file: " + cause.getMessage(), cause.action(), cause);
	}
}
