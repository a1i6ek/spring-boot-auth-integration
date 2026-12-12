package com.avtotet.api.identity;

/** admin-cli's key file is missing or wrong; stops the API at start-up with what to do. */
public class AdminKeyFileException extends IllegalStateException {

	private static final String NEW_KEY = """
		Make a new key: admin panel → Applications → admin-cli → Credentials → Generate a new key. \
		Keep the file it saves, then point ADMIN_CLI_KEY_FILE at it (an absolute path, or one relative \
		to the folder the API runs in). To run without the Admin API, set ADMIN_CLI_KEY_FILE to nothing: ADMIN_CLI_KEY_FILE=""";

	private final String action;

	AdminKeyFileException(String problem) {
		this(problem, NEW_KEY);
	}

	AdminKeyFileException(String problem, String action) {
		super(problem);
		this.action = action;
	}

	public String action() {
		return action;
	}
}
