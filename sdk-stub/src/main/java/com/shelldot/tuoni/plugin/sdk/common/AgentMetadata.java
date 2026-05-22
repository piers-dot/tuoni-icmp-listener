package com.shelldot.tuoni.plugin.sdk.common;

import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public interface AgentMetadata {

    static Builder builder(UUID guid) {
        return new AgentMetadataImpl.Builder(guid);
    }

    UUID guid();
    String username();
    String proc();
    Integer pid();
    String workingDir();
    OperatingSystem os();
    Byte osMajor();
    Byte osMinor();
    String ips();
    String hostname();
    Architecture processArch();
    Architecture osArch();
    Integer ansiCodePage();
    String integrity();
    String agentType();
    Integer agentVersion();
    List<String> features();
    Long payloadId();
    Duration sleep();
    Duration sleepRandom();
    Instant sleepUntil();
    ByteBuffer aesKey();
    EncryptionAlgorithm encryptionAlgorithm();
    Map<String, ?> listenerProperties();
    Map<String, ?> customProperties();
    Capabilities capabilities();

    Builder toBuilder();

    interface Capabilities {
        Set<ExecUnitType> supportedExecUnitTypesForSelfProcess();
        Set<ExecUnitType> supportedExecUnitTypesForOtherProcesses();
    }

    record CapabilitiesImpl(
        Set<ExecUnitType> supportedExecUnitTypesForSelfProcess,
        Set<ExecUnitType> supportedExecUnitTypesForOtherProcesses
    ) implements Capabilities {}

    interface Builder {
        Builder username(String username);
        Builder proc(String proc);
        Builder pid(Integer pid);
        Builder workingDir(String workingDir);
        Builder os(OperatingSystem os);
        Builder osMajor(Byte major);
        Builder osMinor(Byte minor);
        Builder ips(String ips);
        Builder hostname(String hostname);
        Builder processArch(Architecture arch);
        Builder osArch(Architecture arch);
        Builder ansiCodePage(Integer codePage);
        Builder integrity(String integrity);
        Builder agentType(String agentType);
        Builder agentVersion(Integer version);
        Builder features(List<String> features);
        Builder payloadId(Long payloadId);
        Builder sleep(Duration sleep);
        Builder sleepRandom(Duration sleepRandom);
        Builder sleepUntil(Instant sleepUntil);
        Builder aesKey(ByteBuffer key);
        Builder encryptionAlgorithm(EncryptionAlgorithm algorithm);
        Builder listenerProperties(Map<String, ?> props);
        Builder customProperties(Map<String, ?> props);
        Builder capabilities(Capabilities capabilities);
        AgentMetadata build();
    }
}
