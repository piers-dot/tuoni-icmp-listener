package com.icmpc2.plugin.util;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class ShellcodeUtil {

    private ShellcodeUtil() {}

    public static ByteBuffer readClasspathResourceToBuffer(Class<?> clazz, String path) {
        try (InputStream is = clazz.getResourceAsStream(path)) {
            if (is == null) {
                InputStream is2 = clazz.getClassLoader().getResourceAsStream(
                    path.startsWith("/") ? path.substring(1) : path);
                if (is2 == null)
                    throw new RuntimeException("Resource not found: " + path);
                byte[] data = is2.readAllBytes();
                is2.close();
                return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            }
            byte[] data = is.readAllBytes();
            return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        } catch (IOException e) {
            throw new RuntimeException("Failed to read resource: " + path, e);
        }
    }

    public static void replaceBytesInBuffer(ByteBuffer buffer, byte[] oldBytes, byte[] newBytes) {
        if (oldBytes.length != newBytes.length)
            throw new IllegalArgumentException("Old and new byte arrays must be the same length");

        byte[] data = buffer.array();
        int idx = indexOf(data, oldBytes);
        if (idx >= 0) {
            System.arraycopy(newBytes, 0, data, idx, newBytes.length);
        }
    }

    private static int indexOf(byte[] outer, byte[] inner) {
        for (int i = 0; i <= outer.length - inner.length; i++) {
            boolean found = true;
            for (int j = 0; j < inner.length; j++) {
                if (outer[i + j] != inner[j]) {
                    found = false;
                    break;
                }
            }
            if (found) return i;
        }
        return -1;
    }
}
