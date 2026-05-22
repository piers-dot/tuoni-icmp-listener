package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.ShellCodeWithConf;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.SerializationException;

public interface ShellcodeCommand extends Command {
    ShellCodeWithConf generateShellCode(String listenerPluginId, AgentMetadata metadata)
        throws SerializationException;
}
