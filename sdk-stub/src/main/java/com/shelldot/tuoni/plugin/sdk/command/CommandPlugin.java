package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.BasePlugin;
import java.util.List;

public interface CommandPlugin extends BasePlugin<CommandPluginContext> {
    List<? extends CommandTemplate> getCommandTemplates();
}
