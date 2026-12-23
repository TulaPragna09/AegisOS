# AegisOS — AI-Integrated Android OS for Intelligent Security

**AegisOS** is an academic systems-engineering project designing a genuine Android OS-level security service (`AegisSecurityService`) intended to run inside the Android `system_server` process via Binder IPC, paired with offline-trained local AI/ML detection models and a dedicated client dashboard (`AegisClient`).

> **Current Development Status (Plan B — Pre-AOSP Local Development):**
> All code is currently being built and tested on a zero-budget Windows workstation **before** full AOSP OS compilation (Plan A, pending university Linux workstation access).
> - `AegisSecurityService` is **NOT yet running inside `system_server`**.
> - No fake ML predictions or synthetic accuracy metrics are used.
> - Physical device flashing (including OPPO A53) is **strictly out of scope** until Plan A AOSP integration and virtual-device validation are complete on compatible hardware.

## Repository Structure

```text
Aegis_os/
├── ml/                         # Offline Python ML training, evaluation & model weight export
│   ├── url_phishing/           # Component A: Phishing URL detection
│   ├── sms_phishing/           # Component B: SMS phishing detection
│   ├── app_risk/               # Component C: Android application risk analysis
│   └── tests/                  # Feature & exported model verification tests
├── aosp-framework/             # AOSP-targeted Java, AIDL, SELinux drafts & JVM unit tests
│   ├── core/                   # AIDL contracts, Parcelables, AegisSecurityManager
│   ├── services/               # AegisSecurityService, pure-Java inference engine, event store
│   ├── sepolicy/               # Draft SELinux service.te, service_contexts, system_server.te
│   ├── patches/                # Draft SystemServer, SystemServiceRegistry & Manifest changes
│   └── host-tests/             # JUnit 5 verification suite for service & engine logic
├── client-app/                 # AegisClient Android dashboard + pre-AOSP local Binder staging host
└── docs/                       # Architecture & Plan A AOSP migration documentation
```

## Development Phases (Plan B -> Plan A)

1. **Phase 1 (Complete / In Progress):** Free local toolchain installation & GitHub repository initialization.
2. **Phase 2:** Offline AI/ML training, evaluation, and compact model export (`ml/`).
3. **Phase 3:** `AegisSecurityService`, AIDL contract, `AegisSecurityManager`, pure-Java inference engine, and JUnit tests (`aosp-framework/`).
4. **Phase 4:** AOSP `SystemServer`, permission manifest, and SELinux policy drafts (`aosp-framework/sepolicy`, `aosp-framework/patches`).
5. **Phase 5:** `AegisClient` Android application connected over AIDL/Binder to a clearly labeled local staging service (`client-app/`).
6. **Phase 6 (Plan A — University Linux Lab):** Sync AOSP, apply patches, compile `system_server` + SELinux, verify on Cuttlefish/Emulator, and evaluate compatible hardware.
