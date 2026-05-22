package com.shelldot.tuoni.plugin.sdk.payload;

import java.nio.ByteBuffer;

public interface Payload {
    String getFileName();
    PayloadType getPayloadType();
    ByteBuffer serialize();
}
