package com.shelldot.tuoni.plugin.sdk.listener;

import com.shelldot.tuoni.plugin.sdk.BasePlugin;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;

import java.util.List;

public interface ListenerPlugin extends BasePlugin<ListenerPluginContext> {
    default List<NamedConfiguration> getExampleConfigurations() { return List.of(); }
    ConfigurationSchema getConfigurationSchema();
    Listener create(long listenerId, Configuration config, ListenerContext context)
        throws InitializationException, ValidationException;
}
