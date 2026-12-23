package com.aegis.client;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.security.aegis.AegisSecurityManager;
import android.security.aegis.IAegisSecurityService;

import java.lang.reflect.Method;

/**
 * Connects AegisClient to AegisSecurityService:
 * 1. In Plan A (custom AOSP OS), resolves "aegis_security" from Android ServiceManager
 *    inside system_server (or Context.getSystemService("aegis_security")).
 * 2. In Plan B (pre-AOSP testing), falls back via reflection to binding
 *    StagingAegisBinderService (:aegis_staging) over cross-process Binder IPC and
 *    explicitly reports systemServerActive = false.
 */
public final class AegisClientBridge {
    private static final String STAGING_CLASS_NAME =
            "com.aegis.client.staging.StagingAegisBinderService";

    public interface Listener {
        void onConnected(AegisSecurityManager manager, boolean systemServerActive);
        void onDisconnected(String reason);
    }

    private final Context appContext;
    private final Listener listener;
    private boolean boundLocal = false;
    private AegisSecurityManager manager;
    private boolean systemServerActive = false;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            IAegisSecurityService aidl = IAegisSecurityService.Stub.asInterface(service);
            manager = new AegisSecurityManager(appContext, aidl);
            systemServerActive = false;
            listener.onConnected(manager, false);
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            manager = null;
            listener.onDisconnected("Staging Binder service disconnected");
        }
    };

    public AegisClientBridge(Context context, Listener listener) {
        this.appContext = context.getApplicationContext();
        this.listener = listener;
    }

    public void connect() {
        IBinder systemBinder = tryGetSystemServerBinder();
        if (systemBinder != null) {
            IAegisSecurityService aidl = IAegisSecurityService.Stub.asInterface(systemBinder);
            manager = new AegisSecurityManager(appContext, aidl);
            systemServerActive = true;
            listener.onConnected(manager, true);
            return;
        }

        try {
            Class<?> stagingCls = Class.forName(STAGING_CLASS_NAME);
            Intent intent = new Intent(appContext, stagingCls);
            boundLocal = appContext.bindService(intent, connection, Context.BIND_AUTO_CREATE);
            if (!boundLocal) {
                listener.onDisconnected("Failed to bind Plan B staging Binder service");
            }
        } catch (ClassNotFoundException e) {
            listener.onDisconnected("system_server aegis_security unavailable and no staging service present");
        }
    }

    public void disconnect() {
        if (boundLocal) {
            appContext.unbindService(connection);
            boundLocal = false;
        }
        manager = null;
    }

    public AegisSecurityManager getManager() {
        return manager;
    }

    public boolean isSystemServerActive() {
        return systemServerActive;
    }

    private static IBinder tryGetSystemServerBinder() {
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            Method getService = sm.getMethod("getService", String.class);
            Object res = getService.invoke(null, AegisSecurityManager.SERVICE_NAME);
            return (res instanceof IBinder) ? (IBinder) res : null;
        } catch (Throwable ignored) {
            return null;
        }
    }
}
