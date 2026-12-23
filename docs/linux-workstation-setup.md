# Linux Workstation Setup Guide for AegisOS (Plan A)

This beginner-friendly guide explains how to prepare the university **64-bit x86_64 Linux workstation** once you receive access.

---

## 1. Minimum Workstation Requirements Check

Before starting, run these checks in the Linux terminal:

```bash
uname -m                  # Must print x86_64 (ARM64 hosts are unsupported for AOSP builds)
free -h                   # Should show >= 64 GB RAM (or 32 GB + 32 GB swap minimum)
df -h .                   # Needs >= 450 GB free disk space on ext4/fast SSD
egrep -c '(vmx|svm)' /proc/cpuinfo   # Must be >= 1 for Cuttlefish KVM virtualization
```

---

## 2. Install Required Ubuntu Packages (Ubuntu 22.04 / 24.04 LTS)

```bash
sudo apt-get update
sudo apt-get install -y \
  git-core gnupg flex bison build-essential zip curl zlib1g-dev \
  libc6-dev-i386 x11proto-core-dev libx11-dev lib32z1-dev libgl1-mesa-dev \
  libxml2-utils xsltproc unzip fontconfig python3 python3-pip \
  bc ccache rsync adb fastboot
```

Configure Git identity (required by `repo`):

```bash
git config --global user.name "Your Name"
git config --global user.email "your.university.email@example.edu"
```

---

## 3. Install Google `repo` Tool

```bash
mkdir -p ~/.bin
curl https://storage.googleapis.com/git-repo-downloads/repo > ~/.bin/repo
chmod a+rx ~/.bin/repo
echo 'export PATH="$HOME/.bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
repo --version
```

---

## 4. Install Cuttlefish Host Tools (for Virtual Android Device)

Check if KVM is accessible:

```bash
ls -l /dev/kvm
sudo usermod -aG kvm,cvdnetwork,render "$USER"
```

*(Log out and log back in after `usermod` so group memberships take effect.)*

Follow the official AOSP Cuttlefish host package installation (`android-cuttlefish` Debian packages from `source.android.com/docs/setup/create/cuttlefish-get-started`):

```bash
git clone https://github.com/google/android-cuttlefish
cd android-cuttlefish
tools/buildutils/build_packages.sh
sudo dpkg -i ./cuttlefish-base_*.deb ./cuttlefish-user_*.deb || sudo apt-get install -f -y
```

---

## 5. Sync and Build an Unmodified AOSP Baseline First

> [!IMPORTANT]
> Always verify that an **unmodified baseline AOSP build** compiles and boots on Cuttlefish **before** applying any AegisOS changes. That way, if anything breaks later, you know 100% it came from a new change rather than the build machine itself.

```bash
mkdir -p ~/aosp && cd ~/aosp
repo init -u https://android.googlesource.com/platform/manifest -b android-14.0.0_r67
repo sync -c -j8 --no-tags
```

*(Note: verify the latest stable `android-14.0.0_r*` or `android-15.0.0_r*` tag available at the time you sync.)*

Build and boot the unmodified baseline:

```bash
source build/envsetup.sh
lunch aosp_cf_x86_64_phone-trunk_staging-userdebug
m
launch_cvd --daemon
adb devices
adb shell getprop ro.build.fingerprint
```

Once `adb devices` shows the Cuttlefish virtual device booted and responsive, stop Cuttlefish (`stop_cvd`) and proceed to [aosp-system-server-integration-guide.md](file:///c:/Users/Asus/Desktop/Aegis_os/docs/aosp-system-server-integration-guide.md).
