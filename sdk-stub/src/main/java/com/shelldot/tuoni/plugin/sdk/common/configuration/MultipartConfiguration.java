package com.shelldot.tuoni.plugin.sdk.common.configuration;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

public record MultipartConfiguration(
    JsonConfiguration jsonConfiguration,
    Map<String, List<FilePart>> files
) implements Configuration {

    public static MultipartConfiguration of(JsonConfiguration jsonConf, List<FilePart> fileParts) {
        return new MultipartConfiguration(jsonConf, Map.of("default", fileParts));
    }

    public List<FilePart> getFilesWithName(String name) {
        return files.getOrDefault(name, List.of());
    }

    public Optional<FilePart> findFileWithId(UUID fileId) {
        return files.values().stream()
            .flatMap(List::stream)
            .filter(fp -> fileId.equals(fp.getFileId()))
            .findFirst();
    }
}
