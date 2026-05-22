package com.icmpc2.plugin;

import com.shelldot.tuoni.plugin.sdk.command.*;
import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultCollection;
import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultEditor;
import com.shelldot.tuoni.plugin.sdk.common.AgentInfo;
import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.ListenerInfo;
import com.shelldot.tuoni.plugin.sdk.common.PluginIpcType;
import com.shelldot.tuoni.plugin.sdk.common.ShellCodeWithConf;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.JsonConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.SerializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

public class IcmpCommandPlugin implements CommandPlugin {

    private static final Logger log = LoggerFactory.getLogger(IcmpCommandPlugin.class);
    private static final String ICMP_LISTENER_PLUGIN_ID = "piersdot.listener.agent-reverse-icmp";
    static final String BEACON_UPDATE_PROP_PREFIX = "icmp.beacon.update.";

    @Override
    public void init(CommandPluginContext ctx) throws InitializationException {
        log.info("ICMP Command Plugin initialized");
    }

    @Override
    public List<? extends CommandTemplate> getCommandTemplates() {
        return List.of(new IcmpSleepTemplate(), new IcmpSleepUntilTemplate());
    }

    private static boolean isIcmpAgent(AgentInfo agentInfo) {
        for (ListenerInfo li : agentInfo.getActiveListeners()) {
            if (ICMP_LISTENER_PLUGIN_ID.equals(li.getPluginId())) return true;
        }
        return false;
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static JsonNode parseConfig(Configuration config) {
        if (config instanceof JsonConfiguration jc) {
            try {
                return MAPPER.readTree(jc.toJSON());
            } catch (Exception e) {
                log.warn("Failed to parse config JSON: {}", jc.toJSON(), e);
            }
        }
        return MAPPER.createObjectNode();
    }

    private static int extractInt(Configuration config, String field, int defaultVal) {
        JsonNode node = parseConfig(config).get(field);
        if (node == null || node.isNull()) return defaultVal;
        if (node.isNumber()) return node.intValue();
        try { return Integer.parseInt(node.asText()); }
        catch (NumberFormatException e) { return defaultVal; }
    }

    private static String extractString(Configuration config, String field) {
        JsonNode node = parseConfig(config).get(field);
        if (node == null || node.isNull()) return null;
        return node.asText();
    }

    private static ConfigurationSchema schema(String json) {
        return () -> json;
    }

    private static NamedConfiguration named(String name, String json) {
        return new NamedConfiguration(name, (JsonConfiguration) () -> json);
    }

    /* ── sleep ─────────────────────────────────────────────────── */

    private static class IcmpSleepTemplate implements CommandTemplate {
        @Override public String getName() { return "sleep"; }
        @Override public String getDescription() { return "Change agent ICMP beacon interval"; }
        @Override public List<NamedConfiguration> getExampleConfigurations() {
            return List.of(named("default", "{\"sleep\":null,\"sleepRandom\":0}"));
        }
        @Override public ConfigurationSchema getConfigurationSchema() {
            return schema("""
                {
                  "$schema": "https://json-schema.org/draft/2020-12/schema",
                  "type": "object",
                  "properties": {
                    "sleep": {
                      "type": "integer",
                      "description": "Agent sleep time in seconds"
                    },
                    "sleepRandom": {
                      "type": "integer",
                      "description": "Random sleep time in seconds"
                    }
                  },
                  "required": ["sleep"],
                  "positional": {
                    "sleep": { "position": 0, "required": true },
                    "sleepRandom": { "position": 1, "required": false }
                  }
                }""");
        }
        @Override public boolean canSendToAgent(AgentInfo agentInfo) {
            return isIcmpAgent(agentInfo);
        }
        @Override public void validateConfiguration(Configuration config, AgentInfo agentInfo)
                throws ValidationException {}
        @Override
        public Command createCommand(int commandId, AgentInfo agentInfo,
                                     Configuration config, CommandContext ctx)
                throws ValidationException, InitializationException {
            if (config instanceof JsonConfiguration jc) {
                log.debug("sleep config JSON: {}", jc.toJSON());
            }
            int sleepSec = extractInt(config, "sleep", 0);
            int sleepRandomSec = extractInt(config, "sleepRandom", 0);
            if (sleepSec < 0) throw new ValidationException("sleep must be >= 0");
            int minMs = sleepSec * 1000;
            int maxMs = (sleepSec + sleepRandomSec) * 1000;
            String guid = agentInfo.getGuid().toString();
            System.setProperty(BEACON_UPDATE_PROP_PREFIX + guid, minMs + "," + maxMs);
            log.info("ICMP sleep queued for {}: {}s (+{}s random) → beacon {}ms-{}ms",
                guid, sleepSec, sleepRandomSec, minMs, maxMs);
            return new IcmpSleepCommand(commandId, sleepSec, sleepRandomSec);
        }
    }

    private static class IcmpSleepCommand implements ShellcodeCommand {
        private final int commandId;
        private final int sleepSec;
        private final int sleepRandomSec;
        IcmpSleepCommand(int commandId, int sleepSec, int sleepRandomSec) {
            this.commandId = commandId;
            this.sleepSec = sleepSec;
            this.sleepRandomSec = sleepRandomSec;
        }
        @Override
        public ShellCodeWithConf generateShellCode(String listenerPluginId, AgentMetadata metadata)
                throws SerializationException {
            // Send valid TLV so the agent can parse and respond (avoids crash on empty data).
            // The agent handles "http-sleep" with pipe-separated "sleep|random".
            String data = sleepSec + "|" + sleepRandomSec;
            byte[] tlv = buildTlv(commandId, "http-sleep", data);
            return new ShellCodeWithConf(
                ByteBuffer.wrap(tlv), ByteBuffer.allocate(0), PluginIpcType.NO_IPC);
        }
        @Override
        public void parseResult(ByteBuffer data, boolean isLast,
                               CommandResultCollection results, CommandResultEditor editor) {
            if (data != null && data.hasRemaining()) {
                byte[] bytes = new byte[data.remaining()];
                data.get(bytes);
                editor.setTextResult("STDOUT", new String(bytes, StandardCharsets.UTF_8));
            } else {
                editor.setTextResult("STDOUT",
                    "Beacon interval updated to " + sleepSec + "s" +
                    (sleepRandomSec > 0 ? " (+" + sleepRandomSec + "s jitter)" : ""));
            }
            editor.commit();
        }
        @Override public ByteBuffer serializeCommandUpdate(Configuration config) { return null; }
        @Override public void markStatus(CommandStatus status) {}
        @Override public void forceStop() {}
    }

    /* ── sleep-until ───────────────────────────────────────────── */

    private static class IcmpSleepUntilTemplate implements CommandTemplate {
        @Override public String getName() { return "sleep-until"; }
        @Override public String getDescription() { return "Agent pauses ICMP beacons until a specific time"; }
        @Override public List<NamedConfiguration> getExampleConfigurations() {
            return List.of(named("default", "{\"sleepEnds\":null}"));
        }
        @Override public ConfigurationSchema getConfigurationSchema() {
            return schema("""
                {
                  "$schema": "https://json-schema.org/draft/2020-12/schema",
                  "type": "object",
                  "properties": {
                    "sleepEnds": {
                      "type": "string",
                      "format": "date-time",
                      "description": "Specifies when the agent should resume. Accepts Zulu time or UNIX timestamp in seconds."
                    }
                  },
                  "required": ["sleepEnds"],
                  "positional": {
                    "sleepEnds": { "position": 0, "required": true }
                  }
                }""");
        }
        @Override public boolean canSendToAgent(AgentInfo agentInfo) {
            return isIcmpAgent(agentInfo);
        }
        @Override public void validateConfiguration(Configuration config, AgentInfo agentInfo)
                throws ValidationException {}
        @Override
        public Command createCommand(int commandId, AgentInfo agentInfo,
                                     Configuration config, CommandContext ctx)
                throws ValidationException, InitializationException {
            String sleepEnds = extractString(config, "sleepEnds");
            if (sleepEnds == null || sleepEnds.isEmpty()) {
                throw new ValidationException("sleepEnds is required");
            }
            long targetEpochMs;
            try {
                targetEpochMs = java.time.Instant.parse(sleepEnds).toEpochMilli();
            } catch (Exception e) {
                try {
                    targetEpochMs = Long.parseLong(sleepEnds) * 1000;
                } catch (NumberFormatException nfe) {
                    throw new ValidationException("Invalid sleepEnds format: " + sleepEnds);
                }
            }
            long delayMs = targetEpochMs - System.currentTimeMillis();
            if (delayMs <= 0) {
                throw new ValidationException("sleepEnds must be in the future");
            }
            String guid = agentInfo.getGuid().toString();
            int delayMsInt = (int) Math.min(delayMs, Integer.MAX_VALUE);
            System.setProperty(BEACON_UPDATE_PROP_PREFIX + guid, delayMsInt + "," + delayMsInt);
            log.info("ICMP sleep-until queued for {}: {} ({}ms from now)", guid, sleepEnds, delayMs);
            return new IcmpSleepUntilCommand(commandId, sleepEnds);
        }
    }

    private static class IcmpSleepUntilCommand implements ShellcodeCommand {
        private final int commandId;
        private final String sleepEnds;
        IcmpSleepUntilCommand(int commandId, String sleepEnds) {
            this.commandId = commandId;
            this.sleepEnds = sleepEnds;
        }
        @Override
        public ShellCodeWithConf generateShellCode(String listenerPluginId, AgentMetadata metadata)
                throws SerializationException {
            byte[] tlv = buildTlv(commandId, "http-sleep-until", sleepEnds);
            return new ShellCodeWithConf(
                ByteBuffer.wrap(tlv), ByteBuffer.allocate(0), PluginIpcType.NO_IPC);
        }
        @Override
        public void parseResult(ByteBuffer data, boolean isLast,
                               CommandResultCollection results, CommandResultEditor editor) {
            if (data != null && data.hasRemaining()) {
                byte[] bytes = new byte[data.remaining()];
                data.get(bytes);
                editor.setTextResult("STDOUT", new String(bytes, StandardCharsets.UTF_8));
            } else {
                editor.setTextResult("STDOUT", "Agent will sleep until " + sleepEnds);
            }
            editor.commit();
        }
        @Override public ByteBuffer serializeCommandUpdate(Configuration config) { return null; }
        @Override public void markStatus(CommandStatus status) {}
        @Override public void forceStop() {}
    }

    /* ── TLV builder (matching custom command format) ──────────── */

    private static final int TLV_CMD_ROOT = 0x90;
    private static final int TLV_CMD_ID   = 0x11;
    private static final int TLV_CMD_TYPE = 0x12;
    private static final int TLV_CMD_DATA = 0x13;

    private static byte[] buildTlv(int cmdId, String cmdType, String cmdData) {
        byte[] typeBytes = cmdType.getBytes(StandardCharsets.UTF_8);
        byte[] dataBytes = cmdData != null ? cmdData.getBytes(StandardCharsets.UTF_8) : new byte[0];
        byte[] idBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(cmdId).array();

        int childLen = (1 + 4 + idBytes.length)
                     + (1 + 4 + typeBytes.length)
                     + (1 + 4 + dataBytes.length);

        ByteBuffer buf = ByteBuffer.allocate(5 + childLen).order(ByteOrder.LITTLE_ENDIAN);
        buf.put((byte)(TLV_CMD_ROOT | 0x80));
        buf.putInt(childLen);
        buf.put((byte) TLV_CMD_ID);
        buf.putInt(idBytes.length);
        buf.put(idBytes);
        buf.put((byte) TLV_CMD_TYPE);
        buf.putInt(typeBytes.length);
        buf.put(typeBytes);
        buf.put((byte) TLV_CMD_DATA);
        buf.putInt(dataBytes.length);
        buf.put(dataBytes);
        return buf.array();
    }

}
