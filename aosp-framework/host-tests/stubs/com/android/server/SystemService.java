package com.android.server;

import android.content.Context;
import android.os.IBinder;

/**
 * Compile-time stub ONLY for verifying AegisSecurityService.java signatures
 * against the public Android SDK during Plan B (prior to Plan A full AOSP compilation).
 * Do NOT copy this file into AOSP (AOSP provides the real com.android.server.SystemService).
 */
public abstract class SystemService {
    public static final int PHASE_SYSTEM_SERVICES_READY = 500;
    public static final int PHASE_BOOT_COMPLETED = 1000;

    protected SystemService(Context context) {}

    public abstract void onStart();

    public void onBootPhase(int phase) {}

    protected final void publishBinderService(String name, IBinder service) {}
}
