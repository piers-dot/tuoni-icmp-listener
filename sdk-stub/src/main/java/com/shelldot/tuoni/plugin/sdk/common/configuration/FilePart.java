package com.shelldot.tuoni.plugin.sdk.common.configuration;

import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;
import java.util.UUID;

public interface FilePart {
    default UUID getUniqueId() { return getFileId(); }
    UUID getFileId();
    String getFilename();
    Optional<String> getOriginalFileName();
    boolean isEmpty() throws IOException;
    long getSize() throws IOException;
    InputStream openInputStream() throws IOException;
    default byte[] readAllBytes() throws IOException {
        try (InputStream is = openInputStream()) {
            return is.readAllBytes();
        }
    }
}
