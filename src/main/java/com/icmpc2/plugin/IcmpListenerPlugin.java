package com.icmpc2.plugin;

import com.icmpc2.plugin.listener.IcmpListener;
import com.icmpc2.plugin.util.JacksonJsonConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;
import com.shelldot.tuoni.plugin.sdk.listener.*;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.NetworkInterface;
import java.net.InetAddress;
import java.util.Collections;
import java.util.List;

public class IcmpListenerPlugin implements ListenerPlugin {

    private static final Logger log = LoggerFactory.getLogger(IcmpListenerPlugin.class);
    private static final ObjectMapper mapper = new ObjectMapper();
    private ListenerPluginContext pluginContext;

    private static final String CONFIG_SCHEMA = """
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "Agent reverse ICMP Listener",
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "title": "Host",
                        "description": "IP address or hostname for ICMP callbacks"
                    }
                },
                "required": ["host"]
            }
            """;

    @Override
    public void init(ListenerPluginContext pluginContext) throws InitializationException {
        this.pluginContext = pluginContext;
        log.info("ICMP Listener Plugin initialized");
    }

    @Override
    public ConfigurationSchema getConfigurationSchema() {
        return () -> CONFIG_SCHEMA;
    }

    @Override
    public List<NamedConfiguration> getExampleConfigurations() {
        try {
            String c2 = detectC2Address();
            ObjectNode root = mapper.createObjectNode();
            root.put("sleep", 5);
            root.put("sleepRandom", 5);

            ArrayNode callbacks = mapper.createArrayNode();
            ObjectNode cb = mapper.createObjectNode();
            ArrayNode hostsArr = mapper.createArrayNode();
            hostsArr.add(c2);
            cb.set("hosts", hostsArr);
            callbacks.add(cb);
            root.set("icmpCallbacks", callbacks);

            return List.of(
                new NamedConfiguration("default", new JacksonJsonConfiguration(root))
            );
        } catch (Exception e) {
            log.error("Failed to generate example configurations", e);
            return List.of();
        }
    }

    private String detectC2Address() {
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (ni.isLoopback() || !ni.isUp()) continue;
                for (InetAddress addr : Collections.list(ni.getInetAddresses())) {
                    if (addr.isLoopbackAddress() || addr instanceof java.net.Inet6Address) continue;
                    return addr.getHostAddress();
                }
            }
        } catch (Exception e) {
            log.warn("Could not detect C2 address", e);
        }
        return "127.0.0.1";
    }

    @Override
    public Listener create(long listenerId, Configuration config, ListenerContext context)
            throws InitializationException, ValidationException {
        log.info("Creating ICMP listener with ID: {}", listenerId);
        return new IcmpListener(listenerId, config, context, pluginContext);
    }
}
