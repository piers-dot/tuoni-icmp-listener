package com.shelldot.tuoni.plugin.sdk;

import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;

public interface BasePlugin<C> {
    void init(C pluginContext) throws InitializationException;
}
