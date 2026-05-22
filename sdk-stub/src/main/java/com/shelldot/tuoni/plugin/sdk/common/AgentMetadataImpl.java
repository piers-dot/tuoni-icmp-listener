package com.shelldot.tuoni.plugin.sdk.common;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public record AgentMetadataImpl(
    UUID guid,
    String username,
    String proc,
    Integer pid,
    String workingDir,
    OperatingSystem os,
    Byte osMajor,
    Byte osMinor,
    String ips,
    String hostname,
    Architecture processArch,
    Architecture osArch,
    Integer ansiCodePage,
    String integrity,
    String agentType,
    Integer agentVersion,
    List<String> features,
    Long payloadId,
    Duration sleep,
    Duration sleepRandom,
    Instant sleepUntil,
    ByteBuffer aesKey,
    EncryptionAlgorithm encryptionAlgorithm,
    Map<String, ?> listenerProperties,
    Map<String, ?> customProperties,
    AgentMetadata.Capabilities capabilities
) implements AgentMetadata {

    @Override
    public AgentMetadata.Builder toBuilder() {
        return new Builder(this.guid)
            .username(username).proc(proc).pid(pid).workingDir(workingDir)
            .os(os).osMajor(osMajor).osMinor(osMinor).ips(ips).hostname(hostname)
            .processArch(processArch).osArch(osArch).ansiCodePage(ansiCodePage)
            .integrity(integrity).agentType(agentType).agentVersion(agentVersion)
            .features(features).payloadId(payloadId)
            .sleep(sleep).sleepRandom(sleepRandom).sleepUntil(sleepUntil)
            .aesKey(aesKey).encryptionAlgorithm(encryptionAlgorithm)
            .listenerProperties(listenerProperties).customProperties(customProperties)
            .capabilities(capabilities);
    }

    public static class Builder implements AgentMetadata.Builder {
        private final UUID guid;
        private String username, proc, workingDir, ips, hostname, integrity, agentType;
        private Integer pid, ansiCodePage, agentVersion;
        private OperatingSystem os;
        private Byte osMajor, osMinor;
        private Architecture processArch, osArch;
        private List<String> features;
        private Long payloadId;
        private Duration sleep, sleepRandom;
        private Instant sleepUntil;
        private ByteBuffer aesKey;
        private EncryptionAlgorithm encryptionAlgorithm;
        private Map<String, ?> listenerProperties, customProperties;
        private AgentMetadata.Capabilities capabilities;

        public Builder(UUID guid) { this.guid = guid; }

        public Builder username(String v) { this.username = v; return this; }
        public Builder proc(String v) { this.proc = v; return this; }
        public Builder pid(Integer v) { this.pid = v; return this; }
        public Builder workingDir(String v) { this.workingDir = v; return this; }
        public Builder os(OperatingSystem v) { this.os = v; return this; }
        public Builder osMajor(Byte v) { this.osMajor = v; return this; }
        public Builder osMinor(Byte v) { this.osMinor = v; return this; }
        public Builder ips(String v) { this.ips = v; return this; }
        public Builder hostname(String v) { this.hostname = v; return this; }
        public Builder processArch(Architecture v) { this.processArch = v; return this; }
        public Builder osArch(Architecture v) { this.osArch = v; return this; }
        public Builder ansiCodePage(Integer v) { this.ansiCodePage = v; return this; }
        public Builder integrity(String v) { this.integrity = v; return this; }
        public Builder agentType(String v) { this.agentType = v; return this; }
        public Builder agentVersion(Integer v) { this.agentVersion = v; return this; }
        public Builder features(List<String> v) { this.features = v; return this; }
        public Builder payloadId(Long v) { this.payloadId = v; return this; }
        public Builder sleep(Duration v) { this.sleep = v; return this; }
        public Builder sleepRandom(Duration v) { this.sleepRandom = v; return this; }
        public Builder sleepUntil(Instant v) { this.sleepUntil = v; return this; }
        public Builder aesKey(ByteBuffer v) { this.aesKey = v; return this; }
        public Builder encryptionAlgorithm(EncryptionAlgorithm v) { this.encryptionAlgorithm = v; return this; }
        public Builder listenerProperties(Map<String, ?> v) { this.listenerProperties = v; return this; }
        public Builder customProperties(Map<String, ?> v) { this.customProperties = v; return this; }
        public Builder capabilities(AgentMetadata.Capabilities v) { this.capabilities = v; return this; }

        public AgentMetadata build() {
            return new AgentMetadataImpl(guid, username, proc, pid, workingDir, os,
                osMajor, osMinor, ips, hostname, processArch, osArch, ansiCodePage,
                integrity, agentType, agentVersion, features, payloadId,
                sleep, sleepRandom, sleepUntil, aesKey,
                encryptionAlgorithm, listenerProperties, customProperties, capabilities);
        }
    }
}
