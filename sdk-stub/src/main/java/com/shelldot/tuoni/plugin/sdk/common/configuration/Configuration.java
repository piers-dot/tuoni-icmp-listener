package com.shelldot.tuoni.plugin.sdk.common.configuration;

/**
 * Marker interface for listener configuration.
 * Real SDK: sealed interface permits JsonConfiguration, BinaryConfiguration, MultipartConfiguration.
 * Cast to JsonConfiguration to access toJSON().
 */
public interface Configuration {
}
