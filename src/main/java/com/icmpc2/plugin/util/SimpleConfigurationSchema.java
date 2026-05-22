package com.icmpc2.plugin.util;

import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;

import java.util.List;

public record SimpleConfigurationSchema(String schema, List<FileSchema> files)
        implements ConfigurationSchema {

    public SimpleConfigurationSchema(String schema) {
        this(schema, List.of());
    }

    @Override
    public String jsonSchema() {
        return schema;
    }

    @Override
    public List<FileSchema> fileSchemas() {
        return files;
    }
}
