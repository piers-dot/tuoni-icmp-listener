package com.shelldot.tuoni.plugin.sdk.common.exceptions;

public class ValidationException extends Exception {
    public ValidationException(String message) { super(message); }
    public ValidationException(String message, Throwable cause) { super(message, cause); }
}
