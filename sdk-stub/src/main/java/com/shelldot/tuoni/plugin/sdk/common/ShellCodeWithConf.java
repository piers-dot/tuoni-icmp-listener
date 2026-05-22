package com.shelldot.tuoni.plugin.sdk.common;

import java.nio.ByteBuffer;

public record ShellCodeWithConf(ByteBuffer shellcode, ByteBuffer config, PluginIpcType ipcType) {
}
