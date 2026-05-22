package com.shelldot.tuoni.plugin.sdk.listener;

import java.nio.ByteBuffer;

public record AgentResult(int commandId, ByteBuffer resultBuffer, ResultStatus status, String errorMsg) {
    public enum ResultStatus {
        FAILED,
        ONGOING,
        SUCCESS
    }
}
