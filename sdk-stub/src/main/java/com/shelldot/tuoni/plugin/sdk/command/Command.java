package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultCollection;
import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultEditor;
import com.shelldot.tuoni.plugin.sdk.common.AgentInfo;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;

import java.nio.ByteBuffer;

public interface Command {
    void parseResult(ByteBuffer data, boolean isLast, CommandResultCollection results, CommandResultEditor editor);
    ByteBuffer serializeCommandUpdate(Configuration config);
    void markStatus(CommandStatus status);
    void forceStop();
    default void notifyAgentChanged(AgentInfo agentInfo) {}
}
