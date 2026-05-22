package com.shelldot.tuoni.plugin.sdk.listener;

import java.time.Instant;
import java.util.Optional;

public interface SendStatus {
    static SendStatus successful(Instant sendTime) {
        return new SendStatus() {
            public boolean isSkipped() { return false; }
            public boolean isSuccessful() { return true; }
            public boolean isRetryAllowed() { return false; }
            public Optional<Throwable> getFailureCause() { return Optional.empty(); }
            public Optional<Instant> getSendTime() { return Optional.of(sendTime); }
        };
    }

    static SendStatus skipped(String reason) {
        return new SendStatus() {
            public boolean isSkipped() { return true; }
            public boolean isSuccessful() { return false; }
            public boolean isRetryAllowed() { return false; }
            public Optional<Throwable> getFailureCause() { return Optional.empty(); }
            public Optional<Instant> getSendTime() { return Optional.empty(); }
        };
    }

    static SendStatus failure(Throwable cause, Instant sendTime, boolean retryAllowed) {
        return new SendStatus() {
            public boolean isSkipped() { return false; }
            public boolean isSuccessful() { return false; }
            public boolean isRetryAllowed() { return retryAllowed; }
            public Optional<Throwable> getFailureCause() { return Optional.of(cause); }
            public Optional<Instant> getSendTime() { return Optional.of(sendTime); }
        };
    }

    boolean isSkipped();
    boolean isSuccessful();
    boolean isRetryAllowed();
    Optional<Throwable> getFailureCause();
    Optional<Instant> getSendTime();
}
