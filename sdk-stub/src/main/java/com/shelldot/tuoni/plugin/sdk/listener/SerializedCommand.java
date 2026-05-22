package com.shelldot.tuoni.plugin.sdk.listener;

import java.nio.ByteBuffer;

public interface SerializedCommand {
    int getCommandId();
    ByteBuffer getSerializedBytes();
    void setSendStatus(SendStatus status);
}
