package com.icmpc2.plugin.util;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.shelldot.tuoni.plugin.sdk.common.configuration.JsonConfiguration;

public record JacksonJsonConfiguration(ObjectNode node) implements JsonConfiguration {

    private static final ObjectMapper mapper = new ObjectMapper();

    @Override
    public String toJSON() {
        try {
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(node);
        } catch (Exception e) {
            return "{}";
        }
    }
}
