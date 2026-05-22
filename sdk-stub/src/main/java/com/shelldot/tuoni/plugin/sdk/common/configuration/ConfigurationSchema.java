package com.shelldot.tuoni.plugin.sdk.common.configuration;

import java.util.List;

public interface ConfigurationSchema {

    String jsonSchema();

    default List<FileSchema> fileSchemas() {
        return List.of();
    }

    record FileSchema(String name, String description, boolean required) {}
}
