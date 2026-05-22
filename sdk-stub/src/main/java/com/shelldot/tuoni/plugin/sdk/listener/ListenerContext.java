package com.shelldot.tuoni.plugin.sdk.listener;

import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.AgentRegistrationException;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.UUID;

public interface ListenerContext {
    Optional<AgentMetadata> readMetadata(ByteBuffer bytes);
    Agent registerAgent(UUID guid, AgentMetadata metadata) throws AgentRegistrationException;
    Optional<Agent> findRegisteredAgent(UUID guid);
    ListenerPluginContext getPluginContext();
}
