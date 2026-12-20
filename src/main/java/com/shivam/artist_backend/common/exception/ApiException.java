package com.shivam.artist_backend.common.exception;

import org.springframework.http.HttpStatus;

/**
 * Base exception for all domain/business errors that map cleanly to HTTP responses.
 */
public abstract class ApiException extends RuntimeException {

    private final HttpStatus status;
    private final String title;

    protected ApiException(HttpStatus status, String title, String detail) {
        super(detail);
        this.status = status;
        this.title = title;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getTitle() {
        return title;
    }
}
