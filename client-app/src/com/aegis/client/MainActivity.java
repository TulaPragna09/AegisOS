package com.aegis.client;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.security.aegis.AegisRiskReport;
import android.security.aegis.AegisSecurityEvent;
import android.security.aegis.AegisSecurityManager;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * AegisOS Security Client Dashboard.
 * Displays strictly authentic analysis results, risk scores, explanations, OS alerts,
 * persistent scan history, and runtime Binder IPC diagnostics returned by AegisSecurityManager.
 */
public final class MainActivity extends Activity {
    private static final int TAB_DASHBOARD = 0;
    private static final int TAB_URL = 1;
    private static final int TAB_SMS = 2;
    private static final int TAB_APP = 3;
    private static final int TAB_HISTORY = 4;

    private static final String CHANNEL_ID = "aegis_security_alerts";
    private static final String PREFS_NAME = "aegis_demo_history";
    private static final String KEY_SAVED_HISTORY = "saved_events_lines";
    private static final int MAX_SAVED_HISTORY = 60;
    private static final int REQ_POST_NOTIFICATIONS = 1001;

    private static final class AppChoice {
        final String label;
        final String packageName;
        final boolean isSystemApp;

        AppChoice(String label, String packageName, boolean isSystemApp) {
            this.label = label;
            this.packageName = packageName;
            this.isSystemApp = isSystemApp;
        }

        @Override
        public String toString() {
            return label + " (" + packageName + ")";
        }
    }

    private final ExecutorService bgExecutor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicInteger notificationIdSeq = new AtomicInteger(100);

    private AegisClientBridge bridge;
    private AegisSecurityManager securityManager;
    private boolean isSystemServerMode = false;
    private volatile long lastBinderLatencyMs = -1L;

    private TextView modeBannerView;
    private TextView statusTextView;
    private LinearLayout contentContainer;
    private final List<Button> tabButtons = new ArrayList<>();
    private int currentTab = TAB_DASHBOARD;

    private TextView dashModeDetailView;
    private TextView dashSummaryView;
    private TextView dashDiagnosticsView;
    private TextView dashAlertsView;

    private TextView urlBadgeView;
    private TextView urlResultView;
    private ProgressBar urlRiskBar;
    private TextView smsBadgeView;
    private TextView smsResultView;
    private ProgressBar smsRiskBar;
    private TextView appBadgeView;
    private TextView appResultView;
    private ProgressBar appRiskBar;

    private LinearLayout historyListLayout;
    private boolean alertsOnlyFilter = false;

    private EditText urlInput;
    private EditText smsSenderInput;
    private EditText smsBodyInput;
    private EditText appSearchInput;
    private CheckBox includeSystemAppsBox;
    private EditText appPackageInput;
    private Spinner appSpinner;
    private final List<AppChoice> allInstalledApps = new ArrayList<>();
    private final List<AppChoice> filteredApps = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ensureNotificationChannel();
        requestNotificationPermissionIfNeeded();
        buildUi();
        bridge = new AegisClientBridge(this, new AegisClientBridge.Listener() {
            @Override
            public void onConnected(AegisSecurityManager manager, boolean systemServerActive) {
                mainHandler.post(() -> {
                    securityManager = manager;
                    isSystemServerMode = systemServerActive;
                    updateConnectionBanner();
                    refreshDashboardAndHistory();
                });
            }

            @Override
            public void onDisconnected(String reason) {
                mainHandler.post(() -> {
                    securityManager = null;
                    modeBannerView.setText("DISCONNECTED: " + reason);
                    modeBannerView.setTextColor(Color.parseColor("#FCA5A5"));
                    statusTextView.setText("Binder service unavailable");
                });
            }
        });
        bridge.connect();
    }

    @Override
    protected void onDestroy() {
        bridge.disconnect();
        bgExecutor.shutdownNow();
        super.onDestroy();
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                NotificationChannel channel = new NotificationChannel(
                        CHANNEL_ID,
                        "AegisOS Security Alerts",
                        NotificationManager.IMPORTANCE_HIGH);
                channel.setDescription("Notifies when a HIGH or CRITICAL threat is detected.");
                nm.createNotificationChannel(channel);
            }
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(
                        new String[] { "android.permission.POST_NOTIFICATIONS" },
                        REQ_POST_NOTIFICATIONS);
            }
        }
    }

    private void postThreatNotificationIfHigh(AegisRiskReport report) {
        String level = report.getRiskLevel();
        if (!"HIGH".equals(level) && !"CRITICAL".equals(level)) {
            return;
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                        != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) {
            return;
        }
        String reason = report.getReasons().isEmpty()
                ? "Suspicious risk indicators detected."
                : report.getReasons().get(0);
        String body = report.getAnalysisType() + " (" + report.getRiskScore() + "/100): "
                + report.getTargetSummary() + "\n" + reason;

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        builder.setSmallIcon(R.drawable.ic_aegis_shield)
                .setContentTitle("AegisOS " + level + " Threat Alert")
                .setContentText(report.getAnalysisType() + ": " + report.getTargetSummary())
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setAutoCancel(true);
        nm.notify(notificationIdSeq.incrementAndGet(), builder.build());
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#EEF2F6"));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setBackgroundColor(Color.parseColor("#0F172A"));
        header.setPadding(dp(16), dp(14), dp(16), dp(12));

        TextView title = new TextView(this);
        title.setText("AegisOS Security");
        title.setTextColor(Color.WHITE);
        title.setTextSize(20f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title);

        modeBannerView = new TextView(this);
        modeBannerView.setText("Connecting over Binder IPC...");
        modeBannerView.setTextColor(Color.parseColor("#FDE68A"));
        modeBannerView.setTextSize(12f);
        modeBannerView.setTypeface(Typeface.DEFAULT_BOLD);
        modeBannerView.setPadding(0, dp(4), 0, 0);
        header.addView(modeBannerView);

        statusTextView = new TextView(this);
        statusTextView.setText("Waiting for AegisSecurityService...");
        statusTextView.setTextColor(Color.parseColor("#CBD5E1"));
        statusTextView.setTextSize(11f);
        statusTextView.setPadding(0, dp(2), 0, 0);
        header.addView(statusTextView);
        root.addView(header);

        LinearLayout tabBar = new LinearLayout(this);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setBackgroundColor(Color.parseColor("#1E293B"));
        tabBar.setPadding(dp(4), dp(6), dp(4), dp(6));

        String[] labels = {"Dash", "URL", "SMS", "Apps", "Alerts"};
        for (int i = 0; i < labels.length; i++) {
            final int tabIdx = i;
            Button btn = new Button(this);
            btn.setText(labels[i]);
            btn.setTextSize(11.5f);
            btn.setAllCaps(false);
            btn.setTextColor(Color.WHITE);
            btn.setBackgroundColor(Color.TRANSPARENT);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            btn.setLayoutParams(lp);
            btn.setOnClickListener(v -> switchTab(tabIdx));
            tabButtons.add(btn);
            tabBar.addView(btn);
        }
        root.addView(tabBar);

        ScrollView scroll = new ScrollView(this);
        contentContainer = new LinearLayout(this);
        contentContainer.setOrientation(LinearLayout.VERTICAL);
        contentContainer.setPadding(dp(14), dp(14), dp(14), dp(24));
        scroll.addView(contentContainer);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
        switchTab(TAB_DASHBOARD);
    }

    private void switchTab(int tabIdx) {
        currentTab = tabIdx;
        for (int i = 0; i < tabButtons.size(); i++) {
            tabButtons.get(i).setBackgroundColor(
                    i == tabIdx ? Color.parseColor("#2563EB") : Color.TRANSPARENT);
        }
        contentContainer.removeAllViews();

        switch (tabIdx) {
            case TAB_DASHBOARD:
                renderDashboard();
                refreshDashboardAndHistory();
                break;
            case TAB_URL:
                renderUrlTab();
                break;
            case TAB_SMS:
                renderSmsTab();
                break;
            case TAB_APP:
                renderAppTab();
                break;
            case TAB_HISTORY:
                renderHistoryTab();
                refreshDashboardAndHistory();
                break;
        }
    }

    private void renderDashboard() {
        LinearLayout modeCard = makeCard(isSystemServerMode ? "#16A34A" : "#D97706");
        modeCard.addView(makeSectionTitle("Execution Environment"));
        dashModeDetailView = makeBodyText(getModeExplanation());
        modeCard.addView(dashModeDetailView);
        contentContainer.addView(modeCard);

        LinearLayout card = makeCard("#CBD5E1");
        card.addView(makeSectionTitle("Security Posture & Quick Scan"));
        dashSummaryView = makeBodyText("Loading service telemetry...");
        card.addView(dashSummaryView);

        LinearLayout quickRow = new LinearLayout(this);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        Button urlBtn = makePrimaryButton("URL Scan");
        urlBtn.setOnClickListener(v -> switchTab(TAB_URL));
        Button smsBtn = makePrimaryButton("SMS Scan");
        smsBtn.setOnClickListener(v -> switchTab(TAB_SMS));
        Button appBtn = makePrimaryButton("App Risk");
        appBtn.setOnClickListener(v -> switchTab(TAB_APP));

        LinearLayout.LayoutParams qLp1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        LinearLayout.LayoutParams qLp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        qLp2.leftMargin = dp(6);
        LinearLayout.LayoutParams qLp3 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        qLp3.leftMargin = dp(6);
        quickRow.addView(urlBtn, qLp1);
        quickRow.addView(smsBtn, qLp2);
        quickRow.addView(appBtn, qLp3);
        card.addView(quickRow);

        Button refreshBtn = makeSecondaryButton("Refresh Telemetry");
        LinearLayout.LayoutParams refLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        refLp.topMargin = dp(8);
        refreshBtn.setOnClickListener(v -> refreshDashboardAndHistory());
        card.addView(refreshBtn, refLp);
        contentContainer.addView(card);

        LinearLayout diagCard = makeCard("#CBD5E1");
        diagCard.addView(makeSectionTitle("Runtime Diagnostics & Binder Proof"));
        dashDiagnosticsView = makeBodyText(buildDiagnosticsText("Waiting for service..."));
        diagCard.addView(dashDiagnosticsView);
        contentContainer.addView(diagCard);

        LinearLayout alertsCard = makeCard("#CBD5E1");
        alertsCard.addView(makeSectionTitle("Recent High / Critical Alerts"));
        dashAlertsView = makeBodyText("No high-risk alerts recorded yet.");
        alertsCard.addView(dashAlertsView);
        contentContainer.addView(alertsCard);
    }

    private void renderUrlTab() {
        LinearLayout card = makeCard("#CBD5E1");
        card.addView(makeSectionTitle("Phishing URL Analysis"));
        card.addView(makeBodyText("Submit a URL explicitly to AegisSecurityService for local lexical ML inspection."));

        urlInput = makeEditText("https://example.com or http://secure-login.ru/verify");
        card.addView(urlInput);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button sampleSafe = makeSecondaryButton("Sample Safe");
        sampleSafe.setOnClickListener(v -> urlInput.setText("https://www.wikipedia.org"));
        Button samplePhish = makeSecondaryButton("Sample Phish");
        samplePhish.setOnClickListener(v -> urlInput.setText(
                "http://secure-login-verify.account-update.ru/paypal/signin?id=12345"));
        LinearLayout.LayoutParams s1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        LinearLayout.LayoutParams s2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        s2.leftMargin = dp(6);
        btnRow.addView(sampleSafe, s1);
        btnRow.addView(samplePhish, s2);
        card.addView(btnRow);

        Button scanBtn = makePrimaryButton("Analyze URL via Binder");
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        scanLp.topMargin = dp(8);
        scanBtn.setOnClickListener(v -> runUrlScan());
        card.addView(scanBtn, scanLp);

        urlBadgeView = makeRiskBadge("READY");
        card.addView(urlBadgeView);
        urlRiskBar = makeRiskBar();
        card.addView(urlRiskBar);
        urlResultView = makeResultBox("No URL analyzed yet.");
        card.addView(urlResultView);
        contentContainer.addView(card);
    }

    private void renderSmsTab() {
        LinearLayout card = makeCard("#CBD5E1");
        card.addView(makeSectionTitle("SMS Phishing Analysis"));
        card.addView(makeBodyText("Paste an SMS message explicitly. AegisOS never reads your SMS inbox automatically."));

        smsSenderInput = makeEditText("Sender (optional, e.g. BANK-ALERT)");
        card.addView(smsSenderInput);

        smsBodyInput = makeEditText("Paste SMS text here...");
        smsBodyInput.setMinLines(3);
        card.addView(smsBodyInput);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button sampleBenign = makeSecondaryButton("Sample Safe");
        sampleBenign.setOnClickListener(v -> {
            smsSenderInput.setText("Classmate");
            smsBodyInput.setText("Hey, are we still meeting at the library at 3pm for our project review?");
        });
        Button sampleSpam = makeSecondaryButton("Sample Smish");
        sampleSpam.setOnClickListener(v -> {
            smsSenderInput.setText("VK-ALERT");
            smsBodyInput.setText("URGENT! Your bank account is suspended. Verify now at http://bit.ly/fake123 or call 889900");
        });
        LinearLayout.LayoutParams s1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        LinearLayout.LayoutParams s2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        s2.leftMargin = dp(6);
        btnRow.addView(sampleBenign, s1);
        btnRow.addView(sampleSpam, s2);
        card.addView(btnRow);

        Button scanBtn = makePrimaryButton("Analyze SMS via Binder");
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        scanLp.topMargin = dp(8);
        scanBtn.setOnClickListener(v -> runSmsScan());
        card.addView(scanBtn, scanLp);

        smsBadgeView = makeRiskBadge("READY");
        card.addView(smsBadgeView);
        smsRiskBar = makeRiskBar();
        card.addView(smsRiskBar);
        smsResultView = makeResultBox("No SMS analyzed yet.");
        card.addView(smsResultView);
        contentContainer.addView(card);
    }

    private void renderAppTab() {
        LinearLayout card = makeCard("#CBD5E1");
        card.addView(makeSectionTitle("Application Permission Risk Analysis"));
        card.addView(makeBodyText("Filter installed apps below or enter a package name to inspect its permissions."));

        loadInstalledApps();

        appSearchInput = makeEditText("Filter apps by name or package...");
        card.addView(appSearchInput);

        includeSystemAppsBox = new CheckBox(this);
        includeSystemAppsBox.setText("Include Android/System packages");
        includeSystemAppsBox.setTextSize(12.5f);
        includeSystemAppsBox.setChecked(false);
        card.addView(includeSystemAppsBox);

        appSpinner = new Spinner(this);
        ArrayAdapter<AppChoice> adapter = new ArrayAdapter<>(
                this, android.R.layout.simple_spinner_dropdown_item, filteredApps);
        appSpinner.setAdapter(adapter);
        card.addView(appSpinner);

        Runnable refilter = () -> {
            applyAppFilter();
            adapter.notifyDataSetChanged();
        };
        includeSystemAppsBox.setOnCheckedChangeListener((buttonView, isChecked) -> refilter.run());
        appSearchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override
            public void afterTextChanged(Editable s) {
                refilter.run();
            }
        });
        applyAppFilter();
        adapter.notifyDataSetChanged();

        appPackageInput = makeEditText("Or type exact package (e.g. com.aegis.client)");
        card.addView(appPackageInput);

        Button scanBtn = makePrimaryButton("Analyze Application via Binder");
        scanBtn.setOnClickListener(v -> runAppScan());
        card.addView(scanBtn);

        appBadgeView = makeRiskBadge("READY");
        card.addView(appBadgeView);
        appRiskBar = makeRiskBar();
        card.addView(appRiskBar);
        appResultView = makeResultBox("No application analyzed yet.");
        card.addView(appResultView);
        contentContainer.addView(card);
    }

    private void renderHistoryTab() {
        LinearLayout card = makeCard("#CBD5E1");
        card.addView(makeSectionTitle("Security Alerts & Persistent History"));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);

        Button filterBtn = makePrimaryButton(alertsOnlyFilter ? "Show All Events" : "Alerts Only (High/Crit)");
        filterBtn.setOnClickListener(v -> {
            alertsOnlyFilter = !alertsOnlyFilter;
            switchTab(TAB_HISTORY);
        });
        actions.addView(filterBtn, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Button clearBtn = makeSecondaryButton("Clear History");
        clearBtn.setOnClickListener(v -> clearHistory());
        LinearLayout.LayoutParams clrLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        clrLp.leftMargin = dp(8);
        actions.addView(clearBtn, clrLp);
        card.addView(actions);

        historyListLayout = new LinearLayout(this);
        historyListLayout.setOrientation(LinearLayout.VERTICAL);
        historyListLayout.setPadding(0, dp(10), 0, 0);
        card.addView(historyListLayout);
        contentContainer.addView(card);
    }

    private void updateConnectionBanner() {
        if (isSystemServerMode) {
            modeBannerView.setText("SYSTEM_SERVER MODE: Connected to AOSP aegis_security");
            modeBannerView.setTextColor(Color.parseColor("#86EFAC"));
        } else {
            modeBannerView.setText("STAGING MODE (Plan B): :aegis_staging — NOT system_server");
            modeBannerView.setTextColor(Color.parseColor("#FDE68A"));
        }
        if (dashModeDetailView != null) {
            dashModeDetailView.setText(getModeExplanation());
        }
    }

    private String getModeExplanation() {
        if (isSystemServerMode) {
            return "Active Mode: AOSP system_server\n"
                    + "Binder Target: ServiceManager(\"aegis_security\") inside system_server.\n"
                    + "Permissions & SELinux: Enforced by Android OS framework.";
        }
        return "Active Mode: Plan B Pre-AOSP Staging\n"
                + "Binder Target: StagingAegisBinderService (:aegis_staging process).\n"
                + "Uses the exact AIDL interface & ML weights, NOT yet inside system_server.";
    }

    private String buildDiagnosticsText(String status) {
        String latency = lastBinderLatencyMs >= 0 ? (lastBinderLatencyMs + " ms") : "Run a scan to measure";
        return "UI Client PID: " + android.os.Process.myPid()
                + "\nDevice: " + Build.MANUFACTURER + " " + Build.MODEL
                + " (Android " + Build.VERSION.RELEASE + ", API " + Build.VERSION.SDK_INT + ")"
                + "\nLast Binder IPC Latency: " + latency
                + "\nBackend Status: " + status;
    }

    private void refreshDashboardAndHistory() {
        AegisSecurityManager mgr = securityManager;
        if (mgr == null) {
            return;
        }
        bgExecutor.execute(() -> {
            try {
                String status = mgr.getServiceStatus();
                List<AegisSecurityEvent> events = mgr.getRecentEvents(50);
                mainHandler.post(() -> {
                    statusTextView.setText(status);
                    if (currentTab == TAB_DASHBOARD && dashSummaryView != null) {
                        renderDashboardData(status, events);
                    }
                    if (currentTab == TAB_HISTORY && historyListLayout != null) {
                        renderHistoryItems(events);
                    }
                });
            } catch (Throwable t) {
                mainHandler.post(() -> statusTextView.setText("Error querying service: " + t.getMessage()));
            }
        });
    }

    private void renderDashboardData(String status, List<AegisSecurityEvent> events) {
        int safeOrLow = 0;
        int medium = 0;
        int alerts = 0;
        StringBuilder alertSb = new StringBuilder();
        SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss", Locale.US);
        for (AegisSecurityEvent ev : events) {
            String lvl = ev.getRiskLevel();
            if ("HIGH".equals(lvl) || "CRITICAL".equals(lvl)) {
                alerts++;
                if (alerts <= 5) {
                    alertSb.append("• [").append(lvl).append(" ")
                            .append(ev.getRiskScore()).append("/100] ")
                            .append(ev.getAnalysisType()).append(": ")
                            .append(ev.getTargetSummary()).append(" (")
                            .append(sdf.format(new Date(ev.getTimestampMs()))).append(")\n  ")
                            .append(ev.getPrimaryReason()).append("\n\n");
                }
            } else if ("MEDIUM".equals(lvl)) {
                medium++;
            } else {
                safeOrLow++;
            }
        }
        int savedCount = loadSavedHistoryLines().size();
        dashSummaryView.setText(
                "Session Scans (Binder): " + events.size()
                        + "  (Safe/Low: " + safeOrLow + ", Medium: " + medium + ", High/Crit: " + alerts + ")"
                        + "\nSaved Local History Entries: " + savedCount);
        if (dashDiagnosticsView != null) {
            dashDiagnosticsView.setText(buildDiagnosticsText(status));
        }
        dashAlertsView.setText(alerts == 0
                ? "No high-risk alerts recorded in this session yet."
                : alertSb.toString().trim());
    }

    private void renderHistoryItems(List<AegisSecurityEvent> events) {
        historyListLayout.removeAllViews();
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        int shown = 0;
        for (AegisSecurityEvent ev : events) {
            boolean isAlert = "HIGH".equals(ev.getRiskLevel()) || "CRITICAL".equals(ev.getRiskLevel());
            if (alertsOnlyFilter && !isAlert) {
                continue;
            }
            shown++;
            String formatted = String.format(
                    Locale.US,
                    "#%d [%s] %s (%d/100) • %s\nTarget: %s\nReason: %s",
                    ev.getEventId(),
                    ev.getAnalysisType(),
                    ev.getRiskLevel(),
                    ev.getRiskScore(),
                    sdf.format(new Date(ev.getTimestampMs())),
                    ev.getTargetSummary(),
                    ev.getPrimaryReason());
            historyListLayout.addView(makeHistoryRow(formatted, riskColor(ev.getRiskLevel())));
        }

        List<String> saved = loadSavedHistoryLines();
        if (!saved.isEmpty()) {
            TextView header = makeSectionTitle("Saved History Across Sessions (" + saved.size() + ")");
            LinearLayout.LayoutParams hLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            hLp.topMargin = dp(14);
            historyListLayout.addView(header, hLp);

            for (String line : saved) {
                if (alertsOnlyFilter && !line.contains("] HIGH (") && !line.contains("] CRITICAL (")) {
                    continue;
                }
                shown++;
                String border = line.contains("] CRITICAL (") ? "#991B1B"
                        : line.contains("] HIGH (") ? "#DC2626"
                        : line.contains("] MEDIUM (") ? "#D97706"
                        : "#16A34A";
                historyListLayout.addView(makeHistoryRow(line, Color.parseColor(border)));
            }
        }

        if (shown == 0) {
            historyListLayout.addView(makeBodyText("No matching events recorded yet."));
        }
    }

    private TextView makeHistoryRow(String text, int borderColor) {
        TextView row = new TextView(this);
        row.setText(text);
        row.setTextSize(12.5f);
        row.setTextColor(Color.parseColor("#0F172A"));
        row.setPadding(dp(10), dp(8), dp(10), dp(8));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.WHITE);
        bg.setCornerRadius(dp(6));
        bg.setStroke(dp(1), borderColor);
        row.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        row.setLayoutParams(lp);
        return row;
    }

    private void runUrlScan() {
        AegisSecurityManager mgr = securityManager;
        String url = urlInput.getText().toString().trim();
        if (mgr == null || TextUtils.isEmpty(url)) {
            urlResultView.setText("Enter a URL and ensure service is connected.");
            return;
        }
        urlResultView.setText("Analyzing URL over Binder IPC...");
        bgExecutor.execute(() -> {
            try {
                long t0 = System.nanoTime();
                AegisRiskReport report = mgr.analyzeUrl(url);
                long ms = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
                lastBinderLatencyMs = ms;
                saveHistoryEntry(report, ms);
                mainHandler.post(() -> {
                    postThreatNotificationIfHigh(report);
                    displayReport(urlBadgeView, urlResultView, urlRiskBar, report, ms);
                });
            } catch (Throwable t) {
                mainHandler.post(() -> urlResultView.setText("Analysis failed: " + t.getMessage()));
            }
        });
    }

    private void runSmsScan() {
        AegisSecurityManager mgr = securityManager;
        String sender = smsSenderInput.getText().toString().trim();
        String body = smsBodyInput.getText().toString().trim();
        if (mgr == null || TextUtils.isEmpty(body)) {
            smsResultView.setText("Enter SMS text and ensure service is connected.");
            return;
        }
        smsResultView.setText("Analyzing SMS over Binder IPC...");
        bgExecutor.execute(() -> {
            try {
                long t0 = System.nanoTime();
                AegisRiskReport report = mgr.analyzeSms(sender, body);
                long ms = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
                lastBinderLatencyMs = ms;
                saveHistoryEntry(report, ms);
                mainHandler.post(() -> {
                    postThreatNotificationIfHigh(report);
                    displayReport(smsBadgeView, smsResultView, smsRiskBar, report, ms);
                });
            } catch (Throwable t) {
                mainHandler.post(() -> smsResultView.setText("Analysis failed: " + t.getMessage()));
            }
        });
    }

    private void runAppScan() {
        AegisSecurityManager mgr = securityManager;
        String typed = appPackageInput.getText().toString().trim();
        AppChoice selected = (appSpinner.getSelectedItem() instanceof AppChoice)
                ? (AppChoice) appSpinner.getSelectedItem()
                : null;
        String pkg = TextUtils.isEmpty(typed)
                ? (selected != null ? selected.packageName : "")
                : typed;
        if (mgr == null || TextUtils.isEmpty(pkg)) {
            appResultView.setText("Select or type a package name.");
            return;
        }
        appResultView.setText("Analyzing " + pkg + " permissions over Binder IPC...");
        bgExecutor.execute(() -> {
            try {
                long t0 = System.nanoTime();
                AegisRiskReport report = mgr.analyzeApplication(pkg);
                long ms = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
                lastBinderLatencyMs = ms;
                saveHistoryEntry(report, ms);
                mainHandler.post(() -> {
                    postThreatNotificationIfHigh(report);
                    displayReport(appBadgeView, appResultView, appRiskBar, report, ms);
                });
            } catch (Throwable t) {
                mainHandler.post(() -> appResultView.setText("Analysis failed: " + t.getMessage()));
            }
        });
    }

    private void clearHistory() {
        AegisSecurityManager mgr = securityManager;
        if (mgr == null) {
            return;
        }
        bgExecutor.execute(() -> {
            try {
                mgr.clearEventHistory();
                getSharedPreferences(PREFS_NAME, MODE_PRIVATE).edit().remove(KEY_SAVED_HISTORY).apply();
                mainHandler.post(this::refreshDashboardAndHistory);
            } catch (Throwable t) {
                mainHandler.post(() -> statusTextView.setText("Clear failed: " + t.getMessage()));
            }
        });
    }

    private void saveHistoryEntry(AegisRiskReport report, long latencyMs) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        String reason = report.getReasons().isEmpty() ? "" : report.getReasons().get(0);
        String entry = String.format(
                Locale.US,
                "[%s] %s (%d/100) • %s (%d ms)\nTarget: %s\nReason: %s",
                report.getAnalysisType(),
                report.getRiskLevel(),
                report.getRiskScore(),
                sdf.format(new Date(report.getTimestampMs())),
                latencyMs,
                report.getTargetSummary(),
                reason);
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        Set<String> existing = new LinkedHashSet<>(loadSavedHistoryLines());
        List<String> updated = new ArrayList<>();
        updated.add(entry);
        for (String s : existing) {
            if (updated.size() >= MAX_SAVED_HISTORY) {
                break;
            }
            if (!s.equals(entry)) {
                updated.add(s);
            }
        }
        StringBuilder joined = new StringBuilder();
        for (int i = 0; i < updated.size(); i++) {
            if (i > 0) {
                joined.append("\u001E");
            }
            joined.append(updated.get(i));
        }
        prefs.edit().putString(KEY_SAVED_HISTORY, joined.toString()).apply();
    }

    private List<String> loadSavedHistoryLines() {
        String raw = getSharedPreferences(PREFS_NAME, MODE_PRIVATE).getString(KEY_SAVED_HISTORY, "");
        if (TextUtils.isEmpty(raw)) {
            return Collections.emptyList();
        }
        String[] parts = raw.split("\u001E");
        List<String> out = new ArrayList<>(parts.length);
        for (String p : parts) {
            if (!TextUtils.isEmpty(p)) {
                out.add(p);
            }
        }
        return out;
    }

    private void displayReport(
            TextView badge, TextView view, ProgressBar bar, AegisRiskReport report, long latencyMs) {
        int color = riskColor(report.getRiskLevel());
        badge.setText(report.getRiskLevel() + "  •  " + report.getRiskScore() + "/100  •  " + latencyMs + " ms IPC");
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(color);
        badgeBg.setCornerRadius(dp(6));
        badge.setBackground(badgeBg);

        bar.setProgress(report.getRiskScore());
        bar.setProgressTintList(ColorStateList.valueOf(color));

        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.US, "Risk Probability: %.2f%%   (Model: %s)\n",
                report.getProbability() * 100.0, report.getModelVersion()));
        sb.append("Target: ").append(report.getTargetSummary()).append("\n\n");
        sb.append("Explanations:\n");
        for (String r : report.getReasons()) {
            sb.append("  • ").append(r).append("\n");
        }
        sb.append("\nRecommendations:\n");
        for (String rec : report.getRecommendations()) {
            sb.append("  • ").append(rec).append("\n");
        }
        view.setText(sb.toString().trim());
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#F8FAFC"));
        bg.setCornerRadius(dp(8));
        bg.setStroke(dp(2), color);
        view.setBackground(bg);
        refreshDashboardAndHistory();
    }

    private void loadInstalledApps() {
        allInstalledApps.clear();
        PackageManager pm = getPackageManager();
        List<ApplicationInfo> apps = pm.getInstalledApplications(0);
        for (ApplicationInfo ai : apps) {
            boolean isSys = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            CharSequence lbl = pm.getApplicationLabel(ai);
            String label = lbl != null ? lbl.toString() : ai.packageName;
            allInstalledApps.add(new AppChoice(label, ai.packageName, isSys));
        }
        allInstalledApps.sort(Comparator.comparing(a -> a.label.toLowerCase(Locale.US)));
    }

    private void applyAppFilter() {
        filteredApps.clear();
        String query = appSearchInput != null
                ? appSearchInput.getText().toString().trim().toLowerCase(Locale.US)
                : "";
        boolean includeSys = includeSystemAppsBox != null && includeSystemAppsBox.isChecked();
        for (AppChoice item : allInstalledApps) {
            if (!includeSys && item.isSystemApp) {
                continue;
            }
            if (!query.isEmpty()
                    && !item.label.toLowerCase(Locale.US).contains(query)
                    && !item.packageName.toLowerCase(Locale.US).contains(query)) {
                continue;
            }
            filteredApps.add(item);
        }
    }

    private static int riskColor(String level) {
        if ("CRITICAL".equals(level)) return Color.parseColor("#991B1B");
        if ("HIGH".equals(level)) return Color.parseColor("#DC2626");
        if ("MEDIUM".equals(level)) return Color.parseColor("#D97706");
        if ("LOW".equals(level)) return Color.parseColor("#2563EB");
        return Color.parseColor("#16A34A");
    }

    private TextView makeRiskBadge(String initialText) {
        TextView tv = new TextView(this);
        tv.setText(initialText);
        tv.setTextColor(Color.WHITE);
        tv.setTextSize(12f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(dp(10), dp(6), dp(10), dp(6));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#475569"));
        bg.setCornerRadius(dp(6));
        tv.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        tv.setLayoutParams(lp);
        return tv;
    }

    private ProgressBar makeRiskBar() {
        ProgressBar pb = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        pb.setMax(100);
        pb.setProgress(0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(10));
        lp.topMargin = dp(8);
        pb.setLayoutParams(lp);
        return pb;
    }

    private LinearLayout makeCard(String borderHex) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.WHITE);
        bg.setCornerRadius(dp(10));
        bg.setStroke(dp(1), Color.parseColor(borderHex));
        card.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView makeSectionTitle(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(16f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setTextColor(Color.parseColor("#0F172A"));
        tv.setPadding(0, 0, 0, dp(6));
        return tv;
    }

    private TextView makeBodyText(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(13f);
        tv.setTextColor(Color.parseColor("#334155"));
        tv.setPadding(0, 0, 0, dp(8));
        return tv;
    }

    private EditText makeEditText(String hint) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setTextSize(13.5f);
        et.setGravity(Gravity.TOP | Gravity.START);
        return et;
    }

    private Button makePrimaryButton(String label) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setAllCaps(false);
        btn.setTextColor(Color.WHITE);
        btn.setBackgroundColor(Color.parseColor("#2563EB"));
        return btn;
    }

    private Button makeSecondaryButton(String label) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setAllCaps(false);
        btn.setTextColor(Color.WHITE);
        btn.setBackgroundColor(Color.parseColor("#475569"));
        return btn;
    }

    private TextView makeResultBox(String initial) {
        TextView tv = new TextView(this);
        tv.setText(initial);
        tv.setTextSize(13f);
        tv.setTextColor(Color.parseColor("#0F172A"));
        tv.setPadding(dp(12), dp(12), dp(12), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#F8FAFC"));
        bg.setCornerRadius(dp(8));
        bg.setStroke(dp(1), Color.parseColor("#CBD5E1"));
        tv.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        tv.setLayoutParams(lp);
        return tv;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
