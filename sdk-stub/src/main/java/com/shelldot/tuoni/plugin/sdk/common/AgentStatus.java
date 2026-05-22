package com.shelldot.tuoni.plugin.sdk.common;

public enum AgentStatus {
    ACTIVE, INACTIVE, BLOCKED;

    public boolean isActive() { return this == ACTIVE; }
    public boolean isInactive() { return this == INACTIVE; }
    public boolean isBlocked() { return this == BLOCKED; }
}
