package com.shelldot.tuoni.plugin.sdk.common.exceptions;

public class InitializationException extends Exception {

    public InitializationException() {
        super();
    }

    public InitializationException(String message) {
        super(message);
    }

    public InitializationException(String message, Throwable cause) {
        super(message, cause);
    }
}
