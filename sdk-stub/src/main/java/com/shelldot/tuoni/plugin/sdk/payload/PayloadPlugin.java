package com.shelldot.tuoni.plugin.sdk.payload;

import com.shelldot.tuoni.plugin.sdk.BasePlugin;

import java.util.List;

public interface PayloadPlugin extends BasePlugin<PayloadPluginContext> {
    List<? extends PayloadTemplate> getPayloadTemplates();
}
