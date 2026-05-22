package com.shelldot.tuoni.plugin.sdk.common;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public interface AgentInfo {
    UUID getGuid();
    AgentMetadata getLatestMetadata();
    boolean isActive();
    AgentStatus getStatus();
    AgentType getType();
    Set<Long> getAllListenerIds();
    Instant getLastCallbackTime();
    Set<ListenerInfo> getActiveListeners();
}
