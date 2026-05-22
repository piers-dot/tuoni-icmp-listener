package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.common.AgentInfo;
import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;

import java.util.List;

public interface CommandTemplate {
    String getName();
    String getDescription();
    List<NamedConfiguration> getExampleConfigurations();
    ConfigurationSchema getConfigurationSchema();

    default ConfigurationSchema getUpdateSchema() { return null; }

    boolean canSendToAgent(AgentInfo agentInfo);

    default boolean isUserCreatable() { return true; }

    default void validateConfiguration(AgentMetadata metadata, Configuration config) throws ValidationException {}
    void validateConfiguration(Configuration config, AgentInfo agentInfo) throws ValidationException;

    Command createCommand(int commandId, AgentInfo agentInfo, Configuration config, CommandContext ctx)
        throws ValidationException, InitializationException;
}
