package com.shelldot.tuoni.plugin.sdk.payload;

import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;

import java.util.List;

public interface PayloadTemplate {
    String getName();
    String getDescription();
    PayloadType getPayloadType();
    ConfigurationSchema getConfigurationSchema();
    void validateConfiguration(Configuration configuration);
    Payload createPayload(long payloadId, Configuration configuration, List<ListenerShellCode> listenerShellCodes);

    default List<NamedConfiguration> getExampleConfigurations() {
        return List.of();
    }
}
