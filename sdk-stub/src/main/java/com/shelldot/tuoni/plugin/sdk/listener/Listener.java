package com.shelldot.tuoni.plugin.sdk.listener;

import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;

public interface Listener {
    String getInfo();
    ListenerStatus getStatus();
    void start();
    void stop();
    void delete();
    Listener reconfigure(Configuration newConfiguration);

    default boolean isRelayListener() {
        return false;
    }
}
