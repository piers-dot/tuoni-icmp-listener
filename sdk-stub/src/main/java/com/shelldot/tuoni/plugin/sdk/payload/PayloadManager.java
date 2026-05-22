package com.shelldot.tuoni.plugin.sdk.payload;

import com.shelldot.tuoni.plugin.sdk.common.exceptions.PayloadInitializationException;
import java.util.List;

public interface PayloadManager {
    PayloadInfo getPayloadById(long id) throws PayloadInitializationException;
    List<PayloadInfo> getPayloadsByName(String name) throws PayloadInitializationException;
}
