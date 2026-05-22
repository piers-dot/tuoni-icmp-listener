package com.shelldot.tuoni.plugin.sdk.command.result;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.util.function.Function;

public interface CommandResultEditor {
    void setTextResult(String name, String value);
    void updateTextResult(String name, Function<String, String> updater);
    void appendTextResult(String name, String value);
    void removeTextResult(String name);
    void setFile(String name, InputStream is);
    void setFile(String name, ByteBuffer data);
    default void setFile(String name, byte[] data) { setFile(name, ByteBuffer.wrap(data)); }
    void appendToFile(String name, InputStream is);
    void appendToFile(String name, ByteBuffer data);
    void removeFile(String name);
    void setByteArrayResult(String name, byte[] data);
    void setByteArrayResult(String name, ByteBuffer data);
    void removeByteArrayResult(String name);
    void removeAll();
    void addAllFrom(CommandResultCollection collection);
    void commit();
}
