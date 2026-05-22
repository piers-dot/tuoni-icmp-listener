package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;

import java.nio.ByteBuffer;

public interface GenericCommand extends Command {
    ByteBuffer serializeCommandData(AgentMetadata metadata);
}
