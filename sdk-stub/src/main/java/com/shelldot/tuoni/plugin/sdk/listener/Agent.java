package com.shelldot.tuoni.plugin.sdk.listener;

import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InvalidRequestException;

import java.nio.ByteBuffer;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public interface Agent {
    UUID getGuid();
    boolean isActive();
    void setActive(boolean active);
    AgentMetadata getLatestAgentMetadata();
    AgentCommandQueue getCommandQueue();
    CompletableFuture<Void> submitSerializedRequest(AgentMetadata metadata, ByteBuffer data) throws InvalidRequestException;
    CompletableFuture<Void> submitAgentResult(AgentMetadata metadata, AgentResult result) throws InvalidRequestException;
}
