package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;

import java.nio.ByteBuffer;

public interface CommandContext {
    void updateCommand(Configuration config, boolean complete);
    void updateCommandWithFastTrack(ByteBuffer data);
    CommandPluginContext getPluginContext();
}
