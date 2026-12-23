param(
    [string]$SdkRoot = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "D:\Android\Sdk" }),
    [string]$JavaHome = $(if ($env:JAVA_HOME) { $env:JAVA_HOME } else { "D:\DevTools\jdk-17.0.21.1+2" })
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$ClientDir = $PSScriptRoot
$BuildDir = Join-Path $ClientDir "build"
$ResFlatDir = Join-Path $BuildDir "res-flat"
$GenDir = Join-Path $BuildDir "gen"
$ClassesDir = Join-Path $BuildDir "classes"
$DexDir = Join-Path $BuildDir "dex"
$AssetsDir = Join-Path $BuildDir "assets"

$BuildTools = Join-Path $SdkRoot "build-tools\34.0.0"
$AndroidJar = Join-Path $SdkRoot "platforms\android-34\android.jar"
$AidlExe = Join-Path $BuildTools "aidl.exe"
$Aapt2Exe = Join-Path $BuildTools "aapt2.exe"
$D8Bat = Join-Path $BuildTools "d8.bat"
$ZipAlignExe = Join-Path $BuildTools "zipalign.exe"
$ApkSignerBat = Join-Path $BuildTools "apksigner.bat"
$JavacExe = Join-Path $JavaHome "bin\javac.exe"
$KeytoolExe = Join-Path $JavaHome "bin\keytool.exe"

if (Test-Path $BuildDir) { Remove-Item $BuildDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $ResFlatDir, $GenDir, $ClassesDir, $DexDir, "$AssetsDir\aegis_models" | Out-Null

# 1. Stage exported ML model bundles into assets/aegis_models/
Copy-Item (Join-Path $RootDir "aosp-framework\services\core\resources\aegis_models\*.json") "$AssetsDir\aegis_models\" -Force

# 2. Compile AIDL interface from aosp-framework/core/java
$AidlSrc = Join-Path $RootDir "aosp-framework\core\java\android\security\aegis\IAegisSecurityService.aidl"
$AidlInc = Join-Path $RootDir "aosp-framework\core\java"
& $AidlExe "-I$AidlInc" "-o$GenDir" $AidlSrc
if ($LASTEXITCODE -ne 0) { throw "aidl failed with exit code $LASTEXITCODE" }

# 3. Compile and link Android resources + generate R.java
& $Aapt2Exe compile --dir (Join-Path $ClientDir "res") -o (Join-Path $BuildDir "res.zip")
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed with exit code $LASTEXITCODE" }

$UnalignedApk = Join-Path $BuildDir "AegisClient-unaligned.apk"
& $Aapt2Exe link `
    -o $UnalignedApk `
    -I $AndroidJar `
    --manifest (Join-Path $ClientDir "AndroidManifest.xml") `
    --java $GenDir `
    -A $AssetsDir `
    (Join-Path $BuildDir "res.zip")
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed with exit code $LASTEXITCODE" }

# 4. Compile Java sources (AOSP core/AIDL + AegisSecurityCore + AegisClient UI)
$JavaFiles = @()
$JavaFiles += Get-ChildItem -Recurse $GenDir -Filter "*.java" | Select-Object -ExpandProperty FullName
$JavaFiles += Get-ChildItem -Recurse (Join-Path $RootDir "aosp-framework\core\java") -Filter "*.java" | Select-Object -ExpandProperty FullName
$JavaFiles += Get-ChildItem -Recurse (Join-Path $RootDir "aosp-framework\services\core\java\com\android\server\aegis") -Filter "*.java" |
    Where-Object { $_.Name -ne "AegisSecurityService.java" } |
    Select-Object -ExpandProperty FullName
$JavaFiles += Get-ChildItem -Recurse (Join-Path $ClientDir "src") -Filter "*.java" | Select-Object -ExpandProperty FullName

& $JavacExe -source 11 -target 11 -cp $AndroidJar -d $ClassesDir $JavaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }

# 5. Convert bytecode to Dalvik DEX via d8
$ClassFiles = Get-ChildItem -Recurse $ClassesDir -Filter "*.class" | Select-Object -ExpandProperty FullName
& $D8Bat --lib $AndroidJar --min-api 29 --output $DexDir $ClassFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed with exit code $LASTEXITCODE" }

# 6. Inject classes.dex and normalize any Windows '\' zip entry separators to '/'
Push-Location $DexDir
try {
    & (Join-Path $JavaHome "bin\jar.exe") -uf $UnalignedApk "classes.dex"
    if ($LASTEXITCODE -ne 0) { throw "jar failed to add classes.dex" }
} finally {
    Pop-Location
}

$NormPy = Join-Path $BuildDir "normalize_zip.py"
@"
import sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(src, 'r') as zin, zipfile.ZipFile(dst, 'w') as zout:
    for info in zin.infolist():
        data = zin.read(info.filename)
        new_info = zipfile.ZipInfo(info.filename.replace('\\\\', '/'), date_time=info.date_time)
        new_info.compress_type = info.compress_type
        new_info.external_attr = info.external_attr
        zout.writestr(new_info, data)
"@ | Set-Content -Path $NormPy -Encoding UTF8

$FixedApk = Join-Path $BuildDir "AegisClient-fixed.apk"
& (Join-Path $RootDir "ml\.venv\Scripts\python.exe") $NormPy $UnalignedApk $FixedApk
if ($LASTEXITCODE -ne 0) { throw "normalize_zip failed with exit code $LASTEXITCODE" }

$AlignedApk = Join-Path $BuildDir "AegisClient-aligned.apk"
& $ZipAlignExe -f 4 $FixedApk $AlignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign failed with exit code $LASTEXITCODE" }

$CacheDir = Join-Path $ClientDir "build-cache"
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
$Keystore = Join-Path $CacheDir "debug.keystore"
if (-not (Test-Path $Keystore)) {
    & $KeytoolExe -genkeypair -v -keystore $Keystore -storepass android -alias aegisdebug -keypass android `
        -keyalg RSA -keysize 2048 -validity 10000 `
        -dname "CN=AegisOS Debug,O=AegisOS,C=US" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "keytool failed with exit code $LASTEXITCODE" }
}

$FinalApk = Join-Path $BuildDir "AegisClient-debug.apk"
& $ApkSignerBat sign --ks $Keystore --ks-pass pass:android --key-pass pass:android --ks-key-alias aegisdebug --out $FinalApk $AlignedApk
if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed with exit code $LASTEXITCODE" }

& $ApkSignerBat verify --verbose $FinalApk
if ($LASTEXITCODE -ne 0) { throw "apksigner verify failed with exit code $LASTEXITCODE" }

Write-Output "SUCCESS: Built and signed $FinalApk"
