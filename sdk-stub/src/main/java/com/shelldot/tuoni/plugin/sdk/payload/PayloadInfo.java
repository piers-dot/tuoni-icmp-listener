package com.shelldot.tuoni.plugin.sdk.payload;

import com.shelldot.tuoni.plugin.sdk.common.exceptions.PayloadInitializationException;
import java.nio.ByteBuffer;

public interface PayloadInfo {
    enum Status { ACTIVE, INACTIVE }

    Status getStatus();
    String getFileName();
    String getTemplateName();
    PayloadType getPayloadType();
    long getPayloadId();
    ByteBuffer serialize() throws PayloadInitializationException;
    SerializedPayload generate() throws PayloadInitializationException;

    record SerializedPayload(ByteBuffer serialized, long size, byte[] md5Hash) {}
}
