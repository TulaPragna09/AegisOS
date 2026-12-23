# Part 3 Development Plan — AegisOS

## Objective

Transition **AegisOS** from a verified pre-AOSP Windows staging architecture (**Plan B**) into a genuine Android Operating System security service (`AegisSecurityService`) compiled inside **`system_server`** and demonstrated on **Cuttlefish** (**Plan A**), using strictly free tools and without risking your daily OPPO A53 phone.

---

## Phased Roadmap

| Phase | Environment | Key Deliverables | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1: Project Audit** | Windows 11 laptop | Full audit of Plan B files, metrics, missing AOSP build/SELinux pieces, and doc drift | **Done** |
| **Phase 2: Part 3 Architecture** | Design / Blueprint | `system_server`, Binder/AIDL, SELinux, ML-to-Java engine, and Cuttlefish test topology | **Done** |
| **Phase 3: Pre-Integration Prep** | Windows 11 laptop | `Android.bp` blueprints, `privapp-permissions-aegis.xml`, SELinux `file_contexts`, `@hide` API safety, `--json` dumpsys, Linux staging & Cuttlefish scripts, expanded unit tests | **Done** |
| **Phase 4: Client Demonstration App** | Windows 11 laptop | Upgraded `AegisClient` UI with Staging vs `system_server` mode card, visual risk meters, dashboard breakdown, sample test buttons, and `Android.bp` | **Done** |
| **Phase 5: Part 3 Documentation** | Windows 11 laptop | All 6 Part 3 guides, plans, and progress reports | **Done** |
| **Phase 6: University Linux AOSP Build & Cuttlefish Verification** | University Linux Workstation (64-bit Ubuntu, 64 GB RAM, 450+ GB SSD) | Sync AOSP, build unmodified Cuttlefish baseline, apply AegisOS files & patches, verify `service list`, `dumpsys aegis_security`, SELinux Enforcing (`0` denials), and live `AegisClient` in `system_server` mode | **Pending Linux Lab Access** |

---

## Strict Engineering Guardrails

1. **Zero fake results:** All ML metrics, Java test passes, and APK verifications come from actual executed runs.
2. **Honest integration boundary:** Never claim `system_server` execution until Cuttlefish/AOSP build & `adb shell service list` prove it on the university Linux workstation.
3. **Zero cost / zero risk:** No paid cloud VMs, no full AOSP sync on the 8 GB Windows laptop, and no flashing/modifying the OPPO A53.
