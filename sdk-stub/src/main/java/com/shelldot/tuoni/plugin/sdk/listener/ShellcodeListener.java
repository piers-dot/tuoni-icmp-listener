package com.shelldot.tuoni.plugin.sdk.listener;

import com.shelldot.tuoni.plugin.sdk.common.PluginIpcType;
import com.shelldot.tuoni.plugin.sdk.common.ShellCodeWithConf;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.payload.PayloadType;

import java.nio.ByteBuffer;
import java.util.Set;

public interface ShellcodeListener extends Listener {
    Set<PayloadType> getSupportedPayloadTypes();
    ShellCodeWithConf generateShellCode(String pipeName, PayloadType type);
    ByteBuffer serializeUpdatedConfiguration(Configuration config);
}
