package com.shelldot.tuoni.plugin.sdk.listener;

import java.util.Optional;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

public interface AgentCommandQueue {
    void subscribe(Flow.Subscriber<SerializedCommand> subscriber);
    Optional<SerializedCommand> pollCommand();
    Optional<SerializedCommand> pollCommand(long timeout, TimeUnit unit) throws InterruptedException;
}
