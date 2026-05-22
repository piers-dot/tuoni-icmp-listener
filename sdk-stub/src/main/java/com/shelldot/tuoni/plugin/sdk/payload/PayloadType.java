package com.shelldot.tuoni.plugin.sdk.payload;

import com.shelldot.tuoni.plugin.sdk.common.Architecture;
import com.shelldot.tuoni.plugin.sdk.common.OperatingSystem;

public record PayloadType(OperatingSystem operatingSystem, Architecture architecture) {

    public static PayloadType of(OperatingSystem operatingSystem, Architecture architecture) {
        return new PayloadType(operatingSystem, architecture);
    }
}
