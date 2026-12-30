package network.upn.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class MainActivity extends Activity implements TunnelState.Listener {
    private static final int REQ_VPN = 100;
    private static final int REQ_NOTIFICATIONS = 101;

    private ProfileStore store;

    private TextView tabHome;
    private TextView tabConfigs;
    private TextView tabSettings;
    private View panelHome;
    private View panelConfigs;
    private View panelSettings;

    private TextView statusBadge;
    private TextView heroProfileName;
    private TextView heroEndpoint;
    private TextView headerState;
    private TextView errorBanner;
    private Button connectButton;
    private Button diagnosticsButton;
    private TextView cardProfileName;
    private TextView rowEndpoint;
    private TextView rowPeer;
    private TextView clientIdWarning;
    private TextView rowPing;
    private TextView rowPublicIp;
    private TextView rowDownload;
    private TextView rowUpload;
    private TextView rowDuration;

    private EditText importUri;
    private EditText importPassword;
    private TextView configFeedback;
    private LinearLayout profilesList;

    private RadioGroup dnsModeGroup;
    private RadioButton dnsModeAuto;
    private RadioButton dnsModeCustom;
    private EditText dnsPrimaryV4;
    private EditText dnsSecondaryV4;
    private EditText dnsPrimaryV6;
    private EditText dnsSecondaryV6;
    private Button dnsSecondaryToggle;
    private Button dnsSaveButton;
    private Button dnsRestoreButton;
    private CheckBox dnsProfileOverride;
    private TextView dnsActiveValue;
    private TextView dnsScopeHint;
    private TextView dnsFeedback;

    private TextView transportActive;

    private RadioGroup splitModeGroup;
    private RadioButton splitAll;
    private RadioButton splitSelected;
    private RadioButton splitSmart;
    private Button splitSelectAppsButton;
    private TextView splitSelectedSummary;
    private CheckBox splitBypassApps;

    private EditText vpnMtuInput;
    private CheckBox bypassLanCheck;
    private EditText endpointLockInput;
    private RadioGroup clientHelloGroup;
    private RadioButton clientHelloAuto;
    private RadioButton clientHelloChrome;
    private RadioButton clientHelloFirefox;
    private RadioButton clientHelloOff;
    private TextView routesValue;
    private Button tunnelSaveButton;
    private TextView tunnelFeedback;

    private int activeTab = 0;
    private boolean pendingConnect = false;
    private boolean dnsSecondaryVisible = false;
    private boolean dnsLoadingForm = false;
    private boolean dnsPendingApply = false;
    private long dnsPendingRevision = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        applyVersionLabel();
        store = new ProfileStore(this);

        tabHome = findViewById(R.id.tabHome);
        tabConfigs = findViewById(R.id.tabConfigs);
        tabSettings = findViewById(R.id.tabSettings);
        panelHome = findViewById(R.id.panelHome);
        panelConfigs = findViewById(R.id.panelConfigs);
        panelSettings = findViewById(R.id.panelSettings);

        statusBadge = findViewById(R.id.statusBadge);
        heroProfileName = findViewById(R.id.heroProfileName);
        heroEndpoint = findViewById(R.id.heroEndpoint);
        headerState = findViewById(R.id.headerState);
        errorBanner = findViewById(R.id.errorBanner);
        connectButton = findViewById(R.id.connectButton);
        diagnosticsButton = findViewById(R.id.diagnosticsButton);
        cardProfileName = findViewById(R.id.cardProfileName);
        rowEndpoint = findViewById(R.id.rowEndpoint);
        rowPeer = findViewById(R.id.rowPeer);
        clientIdWarning = findViewById(R.id.clientIdWarning);
        rowPing = findViewById(R.id.rowPing);
        rowPublicIp = findViewById(R.id.rowPublicIp);
        rowDownload = findViewById(R.id.rowDownload);
        rowUpload = findViewById(R.id.rowUpload);
        rowDuration = findViewById(R.id.rowDuration);

        importUri = findViewById(R.id.importUri);
        importPassword = findViewById(R.id.importPassword);
        configFeedback = findViewById(R.id.configFeedback);
        profilesList = findViewById(R.id.profilesList);

        dnsModeGroup = findViewById(R.id.dnsModeGroup);
        dnsModeAuto = findViewById(R.id.dnsModeAuto);
        dnsModeCustom = findViewById(R.id.dnsModeCustom);
        dnsPrimaryV4 = findViewById(R.id.dnsPrimaryV4);
        dnsSecondaryV4 = findViewById(R.id.dnsSecondaryV4);
        dnsPrimaryV6 = findViewById(R.id.dnsPrimaryV6);
        dnsSecondaryV6 = findViewById(R.id.dnsSecondaryV6);
        dnsSecondaryToggle = findViewById(R.id.dnsSecondaryToggle);
        dnsSaveButton = findViewById(R.id.dnsSaveButton);
        dnsRestoreButton = findViewById(R.id.dnsRestoreButton);
        dnsProfileOverride = findViewById(R.id.dnsProfileOverride);
        dnsActiveValue = findViewById(R.id.dnsActiveValue);
        dnsScopeHint = findViewById(R.id.dnsScopeHint);
        dnsFeedback = findViewById(R.id.dnsFeedback);

        transportActive = findViewById(R.id.transportActive);

        splitModeGroup = findViewById(R.id.splitModeGroup);
        splitAll = findViewById(R.id.splitAll);
        splitSelected = findViewById(R.id.splitSelected);
        splitSmart = findViewById(R.id.splitSmart);
        splitSelectAppsButton = findViewById(R.id.splitSelectAppsButton);
        splitSelectedSummary = findViewById(R.id.splitSelectedSummary);
        splitBypassApps = findViewById(R.id.splitBypassApps);

        vpnMtuInput = findViewById(R.id.vpnMtuInput);
        bypassLanCheck = findViewById(R.id.bypassLanCheck);
        endpointLockInput = findViewById(R.id.endpointLockInput);
        clientHelloGroup = findViewById(R.id.clientHelloGroup);
        clientHelloAuto = findViewById(R.id.clientHelloAuto);
        clientHelloChrome = findViewById(R.id.clientHelloChrome);
        clientHelloFirefox = findViewById(R.id.clientHelloFirefox);
        clientHelloOff = findViewById(R.id.clientHelloOff);
        routesValue = findViewById(R.id.routesValue);
        tunnelSaveButton = findViewById(R.id.tunnelSaveButton);
        tunnelFeedback = findViewById(R.id.tunnelFeedback);

        final TunnelPrefs tunnelPrefs = new TunnelPrefs(this);
        int storedMtu = tunnelPrefs.getMtu();
        if (storedMtu > 0) {
            vpnMtuInput.setText(String.valueOf(storedMtu));
        }
        bypassLanCheck.setChecked(tunnelPrefs.isBypassLan());
        // Manual server-endpoint lock: a port ("8443"), a host or "host:port";
        // empty or "auto" returns to the per-network learned ordering.
        endpointLockInput.setText(tunnelPrefs.getEndpointLock());
        // DTLS ClientHello mimicry profile: auto (random Chrome/Firefox hello
        // per connect), chrome, firefox or off (plain pion hello).
        selectClientHello(tunnelPrefs.getClientHelloProfile());
        updateRoutesDisplay(tunnelPrefs.isBypassLan());
        // Tunnel Defaults are saved only when the user presses Save: nothing is
        // written on a keystroke, so an unfinished or invalid value (MTU 1400,
        // an endpoint lock with a space) never silently replaces the saved one.
        bypassLanCheck.setOnCheckedChangeListener((buttonView, checked) -> {
            updateRoutesDisplay(checked);
            clearTunnelFeedback();
        });
        vpnMtuInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                clearTunnelFeedback();
            }
        });
        endpointLockInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                clearTunnelFeedback();
            }
        });
        clientHelloGroup.setOnCheckedChangeListener((group, checkedId) -> clearTunnelFeedback());
        tunnelSaveButton.setOnClickListener(v -> onTunnelSaveClicked(tunnelPrefs));
        final SplitPrefs splitPrefs = new SplitPrefs(this);
        splitBypassApps.setChecked(splitPrefs.isBypassSelected());
        splitBypassApps.setOnCheckedChangeListener((buttonView, checked) -> {
            if (splitPrefs.isBypassSelected() != checked) {
                splitPrefs.setBypassSelected(checked);
                notifyTunnelSettingsChanged();
            }
            updateSplitSelectionUi(splitPrefs);
        });

        String initialSplitMode = splitPrefs.getMode();
        if (SplitPrefs.MODE_SELECTED.equals(initialSplitMode)) {
            splitSelected.setChecked(true);
        } else if (SplitPrefs.MODE_SMART.equals(initialSplitMode)) {
            splitSmart.setChecked(true);
        } else {
            splitAll.setChecked(true);
        }
        updateSplitSelectionUi(splitPrefs);
        splitModeGroup.setOnCheckedChangeListener((group, checkedId) -> {
            String mode = SplitPrefs.MODE_ALL;
            if (checkedId == R.id.splitSelected) {
                mode = SplitPrefs.MODE_SELECTED;
            } else if (checkedId == R.id.splitSmart) {
                mode = SplitPrefs.MODE_SMART;
            }
            if (!mode.equals(splitPrefs.getMode())) {
                splitPrefs.setMode(mode);
                TunnelState.Status state = TunnelState.get().status;
                if (TunnelState.isActive(state)) {
                    Toast.makeText(this, "Split tunneling saved. Disconnect and reconnect to apply.", Toast.LENGTH_LONG).show();
                }
            }
            updateSplitSelectionUi(splitPrefs);
        });
        splitSelectAppsButton.setOnClickListener(v -> showSplitAppPicker(splitPrefs));

        updateTransportStatus();

        tabHome.setOnClickListener(v -> selectTab(0));
        tabConfigs.setOnClickListener(v -> selectTab(1));
        tabSettings.setOnClickListener(v -> selectTab(2));
        connectButton.setOnClickListener(v -> onConnectClicked());
        diagnosticsButton.setOnClickListener(v -> onDiagnosticsClicked());
        findViewById(R.id.importButton).setOnClickListener(v -> onImportClicked());

        dnsModeGroup.setOnCheckedChangeListener((group, checkedId) -> {
            if (!dnsLoadingForm) {
                updateDnsFieldState();
            }
        });
        dnsSecondaryToggle.setOnClickListener(v -> {
            dnsSecondaryVisible = !dnsSecondaryVisible;
            if (!dnsSecondaryVisible) {
                dnsSecondaryV4.setText("");
                dnsSecondaryV6.setText("");
            }
            dnsSecondaryToggle.setText(dnsSecondaryVisible ? "Remove secondary DNS" : "Add secondary DNS");
            updateDnsFieldState();
            if (dnsSecondaryVisible && dnsModeCustom.isChecked()) {
                dnsSecondaryV4.requestFocus();
            }
        });
        dnsProfileOverride.setOnCheckedChangeListener((buttonView, checked) -> {
            if (dnsLoadingForm) {
                return;
            }
            Profile active = store.active();
            DnsPrefs prefs = new DnsPrefs(this);
            if (checked && active == null) {
                setDnsLoading(true);
                dnsProfileOverride.setChecked(false);
                setDnsLoading(false);
                showDnsFeedback("Select a profile before enabling a per-profile DNS override.", false);
                return;
            }
            if (checked) {
                DnsConfig override = prefs.getProfileOverride(active.id);
                loadDnsForm(override != null ? override : prefs.getAppConfig());
            } else {
                loadDnsForm(prefs.getAppConfig());
            }
            updateDnsScopeHint();
        });
        dnsSaveButton.setOnClickListener(v -> onDnsSaveClicked());
        dnsRestoreButton.setOnClickListener(v -> onDnsRestoreClicked());

        selectTab(0);
        renderProfiles();
        refreshHome();
    }

    @Override
    protected void onStart() {
        super.onStart();
        TunnelState.addListener(this);
        selectTab(activeTab);
    }

    @Override
    protected void onStop() {
        TunnelState.removeListener(this);
        super.onStop();
    }

    /**
     * Shows the version name of the installed APK (from its manifest) instead of a
     * hard-coded string, so the badge always matches the build the user installed.
     */
    private void applyVersionLabel() {
        String versionName = null;
        try {
            PackageManager packageManager = getPackageManager();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                versionName = packageManager.getPackageInfo(
                        getPackageName(), PackageManager.PackageInfoFlags.of(0)).versionName;
            } else {
                versionName = packageManager.getPackageInfo(getPackageName(), 0).versionName;
            }
        } catch (Exception ignored) {
            // Keep the layout's default label if the package manager cannot answer.
        }
        if (versionName == null) {
            return;
        }
        String trimmed = versionName.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        TextView badge = findViewById(R.id.versionBadge);
        if (badge != null) {
            badge.setText("v" + trimmed);
        }
        TextView value = findViewById(R.id.appVersionValue);
        if (value != null) {
            value.setText(trimmed);
        }
    }

    private void selectTab(int index) {
        activeTab = index;
        panelHome.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        panelConfigs.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        panelSettings.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        styleTab(tabHome, index == 0);
        styleTab(tabConfigs, index == 1);
        styleTab(tabSettings, index == 2);
        if (index == 2) {
            refreshDnsForm();
        }
    }

    private void styleTab(TextView tab, boolean selected) {
        GradientDrawable background = new GradientDrawable();
        background.setCornerRadius(dp(10));
        if (selected) {
            background.setColor(color(R.color.bg_elevated));
            background.setStroke(dp(1), color(R.color.border));
            tab.setTextColor(color(R.color.accent_cyan));
            tab.setTypeface(null, Typeface.BOLD);
        } else {
            background.setColor(Color.TRANSPARENT);
            tab.setTextColor(color(R.color.text_muted));
            tab.setTypeface(null, Typeface.NORMAL);
        }
        tab.setBackground(background);
    }

    private void refreshHome() {
        Profile profile = store.active();
        if (profile == null) {
            heroProfileName.setText("No profile selected");
            heroEndpoint.setText("Import a configuration to get started");
            cardProfileName.setText("No profile selected");
            rowEndpoint.setText("—");
            rowPeer.setText("—");
            clientIdWarning.setVisibility(View.GONE);
            return;
        }
        heroProfileName.setText(profile.name);
        heroEndpoint.setText(profile.endpoint);
        cardProfileName.setText(profile.name);
        rowEndpoint.setText(profile.endpoint);
        rowPeer.setText("WebRTC Direct (upn://v2)");
        clientIdWarning.setVisibility(profile.isV2() ? View.GONE : View.VISIBLE);
    }

    @Override
    public void onTunnelStateChanged(TunnelState.Snapshot snapshot) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        int stateColor;
        String label;
        boolean operational = TunnelState.isOperational(snapshot.status);
        boolean connecting = TunnelState.isConnecting(snapshot.status);
        boolean reconnecting = TunnelState.isReconnecting(snapshot.status);
        boolean dataPathFailed = operational
                && (snapshot.dataPathState == TunnelState.DATA_PATH_FAILED
                || snapshot.message.contains("data path not verified"));
        switch (snapshot.status) {
            case CONNECTED:
            case DATA_PLANE_OPERATIONAL:
                if (dataPathFailed) {
                    label = snapshot.status == TunnelState.Status.CONNECTED ? "Handshake only" : "Connected (unverified)";
                    stateColor = color(R.color.status_warning);
                } else if (snapshot.dataPathState == TunnelState.DATA_PATH_VERIFIED
                        || snapshot.dataPathState == TunnelState.DATA_PATH_ACTIVE) {
                    label = "Connected";
                    stateColor = color(R.color.status_success);
                } else if (snapshot.publicIp == null || snapshot.publicIp.isEmpty()) {
                    label = "Verifying…";
                    stateColor = color(R.color.status_warning);
                } else {
                    label = "Connected";
                    stateColor = color(R.color.status_success);
                }
                break;
            case CONNECTING:
            case ENDPOINT_REACHABLE:
            case SESSION_ESTABLISHING:
            case AUTHENTICATED:
                label = "Connecting…";
                stateColor = color(R.color.status_warning);
                break;
            case RECONNECTING:
                label = "Reconnecting…";
                stateColor = color(R.color.status_warning);
                break;
            case ERROR:
                label = "Error";
                stateColor = color(R.color.status_error);
                break;
            default:
                label = "Disconnected";
                stateColor = color(R.color.text_muted);
                break;
        }

        statusBadge.setText(label);
        statusBadge.setTextColor(stateColor);
        GradientDrawable badgeBackground = new GradientDrawable();
        badgeBackground.setCornerRadius(dp(999));
        badgeBackground.setColor(withAlpha(stateColor, 0x26));
        badgeBackground.setStroke(dp(1), withAlpha(stateColor, 0x80));
        statusBadge.setBackground(badgeBackground);

        if (operational) {
            connectButton.setText("Disconnect");
            connectButton.setBackgroundResource(R.drawable.bg_danger_button);
            connectButton.setTextColor(Color.WHITE);
            heroProfileName.setText(snapshot.profileName);
            heroEndpoint.setText(snapshot.vpnIp.isEmpty() ? "Tunnel active" : "VPN IP " + snapshot.vpnIp);
            cardProfileName.setText(snapshot.profileName);
            headerState.setText(snapshot.vpnIp.isEmpty() ? "VPN TUNNEL" : "VPN " + snapshot.vpnIp);
        } else if (connecting || reconnecting) {
            connectButton.setText("Cancel");
            connectButton.setBackgroundResource(R.drawable.bg_secondary_button);
            connectButton.setTextColor(color(R.color.text_primary));
            heroProfileName.setText(snapshot.profileName.isEmpty() ? "UPN" : snapshot.profileName);
            if (reconnecting) {
                heroEndpoint.setText("Reconnecting after network change…");
            } else if (!snapshot.message.isEmpty()) {
                heroEndpoint.setText(snapshot.message);
            } else {
                heroEndpoint.setText("Establishing tunnel…");
            }
            headerState.setText("VPN TUNNEL");
        } else {
            connectButton.setText("Connect");
            connectButton.setBackgroundResource(R.drawable.bg_primary_button);
            connectButton.setTextColor(color(R.color.button_text_dark));
            headerState.setText("VPN TUNNEL");
            refreshHome();
        }

        if ((snapshot.status == TunnelState.Status.ERROR || dataPathFailed)
                && !snapshot.message.isEmpty()) {
            errorBanner.setText(snapshot.message);
            errorBanner.setVisibility(View.VISIBLE);
        } else {
            errorBanner.setVisibility(View.GONE);
        }

        rowPing.setText(snapshot.rttMs >= 0 ? snapshot.rttMs + " ms" : "—");
        rowPublicIp.setText(snapshot.publicIp == null || snapshot.publicIp.isEmpty() ? "—" : snapshot.publicIp);
        rowDownload.setText(formatRate(snapshot.rxSpeed));
        rowUpload.setText(formatRate(snapshot.txSpeed));
        long durationMs = operational && snapshot.connectedAt > 0
                ? Math.max(0, System.currentTimeMillis() - snapshot.connectedAt)
                : 0L;
        rowDuration.setText(formatDuration(durationMs));

        refreshDnsActiveDisplay();
        handlePendingDnsResult(snapshot);
        updateTransportStatus();
    }

    private void notifyTunnelSettingsChanged() {
        TunnelState.Status state = TunnelState.get().status;
        if (TunnelState.isActive(state)) {
            Toast.makeText(this, "Tunnel settings saved. Disconnect and reconnect to apply.", Toast.LENGTH_LONG).show();
        }
    }

    private void updateRoutesDisplay(boolean bypassLan) {
        if (routesValue == null) {
            return;
        }
        routesValue.setText(bypassLan
                ? "Public IPv4 ranges only (LAN bypassed); IPv4-only interface"
                : "0.0.0.0/0 via VPN; IPv4-only interface (no IPv6 route)");
    }

    /** Shows the Save result under the Tunnel Defaults fields (green or red). */
    private void showTunnelFeedback(String message, boolean success) {
        if (tunnelFeedback == null) {
            return;
        }
        tunnelFeedback.setText(message);
        tunnelFeedback.setTextColor(color(success ? R.color.status_success : R.color.status_error));
        tunnelFeedback.setVisibility(View.VISIBLE);
    }

    /** A new edit makes the previous Save result stale. */
    private void clearTunnelFeedback() {
        if (tunnelFeedback != null) {
            tunnelFeedback.setVisibility(View.GONE);
        }
    }

    /**
     * Validates and stores the Tunnel Defaults form. Nothing is saved when a
     * field is invalid; the first problem is shown under the fields and the
     * saved settings stay as they were.
     */
    /** Selects the ClientHello radio button matching a stored profile. */
    private void selectClientHello(String profile) {
        String p = TunnelPrefs.normalizeClientHello(profile);
        if (TunnelPrefs.CLIENTHELLO_CHROME.equals(p)) {
            clientHelloChrome.setChecked(true);
        } else if (TunnelPrefs.CLIENTHELLO_FIREFOX.equals(p)) {
            clientHelloFirefox.setChecked(true);
        } else if (TunnelPrefs.CLIENTHELLO_OFF.equals(p)) {
            clientHelloOff.setChecked(true);
        } else {
            clientHelloAuto.setChecked(true);
        }
    }

    /** The ClientHello profile picked in the Tunnel Defaults form. */
    private String selectedClientHello() {
        int id = clientHelloGroup.getCheckedRadioButtonId();
        if (id == R.id.clientHelloChrome) {
            return TunnelPrefs.CLIENTHELLO_CHROME;
        }
        if (id == R.id.clientHelloFirefox) {
            return TunnelPrefs.CLIENTHELLO_FIREFOX;
        }
        if (id == R.id.clientHelloOff) {
            return TunnelPrefs.CLIENTHELLO_OFF;
        }
        return TunnelPrefs.CLIENTHELLO_AUTO;
    }

    private void onTunnelSaveClicked(TunnelPrefs prefs) {
        TunnelSettingsForm.Result result = TunnelSettingsForm.validate(
                vpnMtuInput.getText().toString(),
                bypassLanCheck.isChecked(),
                endpointLockInput.getText().toString(),
                selectedClientHello());
        if (!result.isValid()) {
            showTunnelFeedback(result.error, false);
            return;
        }
        boolean changed = result.differsFrom(prefs.getMtu(), prefs.isBypassLan(),
                prefs.getEndpointLock(), prefs.getClientHelloProfile());
        prefs.setMtu(result.mtu);
        prefs.setBypassLan(result.bypassLan);
        prefs.setEndpointLock(result.endpointLock);
        prefs.setClientHelloProfile(result.clientHello);
        // Show the normalised values back ("auto" becomes empty, spaces trimmed).
        if (!result.mtuText().equals(vpnMtuInput.getText().toString().trim())) {
            vpnMtuInput.setText(result.mtuText());
        }
        if (!result.endpointLock.equals(endpointLockInput.getText().toString().trim())) {
            endpointLockInput.setText(result.endpointLock);
        }
        updateRoutesDisplay(result.bypassLan);
        TunnelState.Status state = TunnelState.get().status;
        String message;
        if (TunnelState.isActive(state)) {
            message = changed
                    ? "Saved. Disconnect and reconnect to apply."
                    : "Saved. No changes to apply.";
        } else {
            message = changed
                    ? "Saved. Applies on the next connect."
                    : "Saved. No changes to apply.";
        }
        showTunnelFeedback(message, true);
    }

    private void updateSplitSelectionUi(SplitPrefs prefs) {
        boolean selectedMode = SplitPrefs.MODE_SELECTED.equals(prefs.getMode());
        splitSelectAppsButton.setVisibility(selectedMode ? View.VISIBLE : View.GONE);
        splitSelectedSummary.setVisibility(selectedMode ? View.VISIBLE : View.GONE);
        splitBypassApps.setVisibility(selectedMode ? View.VISIBLE : View.GONE);
        if (selectedMode) {
            boolean bypass = prefs.isBypassSelected();
            splitBypassApps.setChecked(bypass);
            int count = prefs.getSelectedPackages().size();
            splitSelectAppsButton.setText(count == 0
                    ? "Select apps"
                    : "Select apps (" + count + " selected)");
            if (bypass) {
                splitSelectedSummary.setText(count == 0
                        ? "No apps selected — all apps use the VPN."
                        : "Selected apps bypass the VPN; all other apps use it.");
            } else {
                splitSelectedSummary.setText(count == 0
                        ? "No apps selected — all apps will be tunneled."
                        : "Only the selected apps use the VPN; other apps connect directly.");
            }
        }
    }

    private void showSplitAppPicker(SplitPrefs prefs) {
        PackageManager pm = getPackageManager();
        Intent intent = new Intent(Intent.ACTION_MAIN);
        intent.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> activities = pm.queryIntentActivities(intent, 0);
        Set<String> seen = new HashSet<>();
        List<String[]> entries = new ArrayList<>();
        for (ResolveInfo info : activities) {
            if (info.activityInfo == null) {
                continue;
            }
            String pkg = info.activityInfo.packageName;
            if (pkg == null || pkg.equals(getPackageName()) || !seen.add(pkg)) {
                continue;
            }
            CharSequence label = info.loadLabel(pm);
            entries.add(new String[]{label == null ? pkg : label.toString(), pkg});
        }
        Collections.sort(entries, (a, b) -> a[0].compareToIgnoreCase(b[0]));
        if (entries.isEmpty()) {
            Toast.makeText(this, "No installed apps found", Toast.LENGTH_SHORT).show();
            return;
        }
        final String[] labels = new String[entries.size()];
        final String[] packages = new String[entries.size()];
        for (int i = 0; i < entries.size(); i++) {
            labels[i] = entries.get(i)[0];
            packages[i] = entries.get(i)[1];
        }
        final Set<String> selected = prefs.getSelectedPackages();
        final boolean[] checked = new boolean[packages.length];
        for (int i = 0; i < packages.length; i++) {
            checked[i] = selected.contains(packages[i]);
        }
        new AlertDialog.Builder(this)
                .setTitle("Tunnel only selected apps")
                .setMultiChoiceItems(labels, checked, (dialog, which, isChecked) -> checked[which] = isChecked)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Save", (dialog, which) -> {
                    Set<String> chosen = new LinkedHashSet<>();
                    for (int i = 0; i < packages.length; i++) {
                        if (checked[i]) {
                            chosen.add(packages[i]);
                        }
                    }
                    prefs.setSelectedPackages(chosen);
                    updateSplitSelectionUi(prefs);
                    Toast.makeText(this, "Split tunneling apps saved", Toast.LENGTH_SHORT).show();
                })
                .show();
    }

    private void updateTransportStatus() {
        if (transportActive != null) {
            transportActive.setText("Tunnel transport: WebRTC (UDP)");
        }
    }

    private void setDnsLoading(boolean loading) {
        dnsLoadingForm = loading;
    }

    private void refreshDnsForm() {
        Profile active = store.active();
        DnsPrefs prefs = new DnsPrefs(this);
        setDnsLoading(true);
        dnsProfileOverride.setEnabled(active != null);
        boolean override = active != null && prefs.hasProfileOverride(active.id);
        dnsProfileOverride.setChecked(override);
        setDnsLoading(false);
        DnsConfig cfg = override ? prefs.getProfileOverride(active.id) : prefs.getAppConfig();
        loadDnsForm(cfg == null ? DnsConfig.automatic() : cfg);
        updateDnsScopeHint();
        refreshDnsActiveDisplay();
    }

    private void loadDnsForm(DnsConfig config) {
        DnsConfig cfg = config == null ? DnsConfig.automatic() : config.normalized();
        setDnsLoading(true);
        if (cfg.isCustom()) {
            dnsModeCustom.setChecked(true);
        } else {
            dnsModeAuto.setChecked(true);
        }
        setDnsLoading(false);
        dnsPrimaryV4.setText(cfg.primaryV4);
        dnsSecondaryV4.setText(cfg.secondaryV4);
        dnsPrimaryV6.setText(cfg.primaryV6);
        dnsSecondaryV6.setText(cfg.secondaryV6);
        dnsSecondaryVisible = !cfg.secondaryV4.isEmpty() || !cfg.secondaryV6.isEmpty();
        dnsSecondaryToggle.setText(dnsSecondaryVisible ? "Remove secondary DNS" : "Add secondary DNS");
        dnsFeedback.setVisibility(View.GONE);
        updateDnsFieldState();
    }

    private void updateDnsFieldState() {
        boolean custom = dnsModeCustom.isChecked();
        boolean showSecondary = custom && dnsSecondaryVisible;
        setDnsFieldEnabled(dnsPrimaryV4, custom);
        setDnsFieldEnabled(dnsPrimaryV6, custom);
        setDnsFieldEnabled(dnsSecondaryV4, showSecondary);
        setDnsFieldEnabled(dnsSecondaryV6, showSecondary);
        dnsSecondaryV4.setVisibility(showSecondary ? View.VISIBLE : View.GONE);
        dnsSecondaryV6.setVisibility(showSecondary ? View.VISIBLE : View.GONE);
        dnsSecondaryToggle.setVisibility(custom ? View.VISIBLE : View.GONE);
        dnsSecondaryToggle.setEnabled(custom);
    }

    private void setDnsFieldEnabled(EditText field, boolean enabled) {
        field.setEnabled(enabled);
        field.setAlpha(enabled ? 1f : 0.45f);
    }

    private void updateDnsScopeHint() {
        Profile active = store.active();
        if (dnsProfileOverride.isChecked() && active != null) {
            dnsScopeHint.setText("Editing: DNS override for \"" + active.name + "\"");
        } else if (active != null) {
            dnsScopeHint.setText("Editing: application-wide DNS defaults for all profiles");
        } else {
            dnsScopeHint.setText("No active profile — editing application-wide DNS defaults");
        }
    }

    private DnsConfig readDnsForm() {
        boolean custom = dnsModeCustom.isChecked();
        return new DnsConfig(
                custom ? DnsConfig.MODE_CUSTOM : DnsConfig.MODE_AUTO,
                fieldText(dnsPrimaryV4),
                dnsSecondaryVisible ? fieldText(dnsSecondaryV4) : "",
                fieldText(dnsPrimaryV6),
                dnsSecondaryVisible ? fieldText(dnsSecondaryV6) : ""
        ).normalized();
    }

    private static String fieldText(EditText field) {
        return field.getText() == null ? "" : field.getText().toString();
    }

    private void onDnsSaveClicked() {
        DnsConfig cfg = readDnsForm();
        String error = DnsConfig.validate(cfg);
        if (error != null) {
            showDnsFeedback(error, false);
            return;
        }
        Profile active = store.active();
        boolean profileScope = dnsProfileOverride.isChecked();
        if (profileScope && active == null) {
            showDnsFeedback("Select a profile before saving a per-profile DNS override.", false);
            return;
        }
        if (TunnelState.isOperational(TunnelState.get().status)) {
            dnsPendingApply = true;
            dnsPendingRevision = TunnelState.get().dnsRevision;
            showDnsFeedback("Applying DNS to the VPN interface…", true);
            sendApplyDns(cfg, profileScope, active);
        } else {
            DnsPrefs prefs = new DnsPrefs(this);
            if (profileScope) {
                prefs.setProfileOverride(active.id, cfg);
            } else {
                prefs.setAppConfig(cfg);
            }
            updateDnsScopeHint();
            refreshDnsActiveDisplay();
            showDnsFeedback("Saved. DNS will be applied to the VPN interface when you connect.", true);
        }
    }

    private void onDnsRestoreClicked() {
        Profile active = store.active();
        boolean profileScope = dnsProfileOverride.isChecked() && active != null;
        DnsConfig defaults = DnsConfig.automatic();
        loadDnsForm(defaults);
        if (TunnelState.isOperational(TunnelState.get().status)) {
            dnsPendingApply = true;
            dnsPendingRevision = TunnelState.get().dnsRevision;
            showDnsFeedback("Restoring automatic DNS…", true);
            sendApplyDns(defaults, profileScope, active);
        } else {
            DnsPrefs prefs = new DnsPrefs(this);
            if (profileScope) {
                prefs.clearProfileOverride(active.id);
            } else {
                prefs.setAppConfig(defaults);
            }
            refreshDnsActiveDisplay();
            showDnsFeedback(profileScope
                    ? "Profile override removed. Automatic DNS will be used for this profile."
                    : "Restored application DNS defaults (Automatic DNS).", true);
        }
    }

    private void sendApplyDns(DnsConfig cfg, boolean profileScope, Profile active) {
        Intent intent = new Intent(this, UpnVpnService.class).setAction(UpnVpnService.ACTION_APPLY_DNS);
        intent.putExtra(UpnVpnService.EXTRA_DNS_SCOPE, profileScope ? "profile" : "app");
        if (profileScope && active != null) {
            intent.putExtra(UpnVpnService.EXTRA_DNS_PROFILE_ID, active.id);
        }
        intent.putExtra(UpnVpnService.EXTRA_DNS_MODE, cfg.mode);
        intent.putExtra(UpnVpnService.EXTRA_DNS_PRIMARY_V4, cfg.primaryV4);
        intent.putExtra(UpnVpnService.EXTRA_DNS_SECONDARY_V4, cfg.secondaryV4);
        intent.putExtra(UpnVpnService.EXTRA_DNS_PRIMARY_V6, cfg.primaryV6);
        intent.putExtra(UpnVpnService.EXTRA_DNS_SECONDARY_V6, cfg.secondaryV6);
        startService(intent);
    }

    private void handlePendingDnsResult(TunnelState.Snapshot snapshot) {
        if (!dnsPendingApply) {
            return;
        }
        if (snapshot.dnsError != null && !snapshot.dnsError.isEmpty()) {
            dnsPendingApply = false;
            String error = snapshot.dnsError;
            refreshDnsForm();
            showDnsFeedback(error, false);
            return;
        }
        if (snapshot.dnsRevision != dnsPendingRevision) {
            dnsPendingApply = false;
            String message = "DNS applied and verified through the tunnel: " + snapshot.dns
                    + " (" + dnsSourceLabel(snapshot.dnsSource) + ").";
            refreshDnsForm();
            showDnsFeedback(message, true);
        }
    }

    private void refreshDnsActiveDisplay() {
        if (dnsActiveValue == null) {
            return;
        }
        TunnelState.Snapshot snapshot = TunnelState.get();
        if (TunnelState.isOperational(snapshot.status) && snapshot.dns != null && !snapshot.dns.isEmpty()) {
            dnsActiveValue.setText(snapshot.dns + " (" + dnsSourceLabel(snapshot.dnsSource) + ")\napplied to VPN interface and verified");
            return;
        }
        Profile active = store.active();
        DnsPrefs prefs = new DnsPrefs(this);
        String serverDns = active == null ? "" : active.dnsPrimaryV4;
        try {
            DnsConfig.Effective eff = DnsConfig.resolveEffective(
                    prefs.getAppConfig(),
                    active == null ? null : prefs.getProfileOverride(active.id),
                    serverDns,
                    "9.9.9.9");
            StringBuilder text = new StringBuilder(eff.serversDisplay())
                    .append(" (")
                    .append(eff.sourceLabel())
                    .append(")\n");
            if (TunnelState.isOperational(snapshot.status)) {
                text.append("applying…");
            } else {
                text.append("not applied — VPN disconnected\nwill be applied on connect");
            }
            if (eff.ipv6 != null && !eff.ipv6.isEmpty()) {
                text.append("\n").append(eff.notes);
            }
            dnsActiveValue.setText(text.toString());
        } catch (IllegalArgumentException e) {
            dnsActiveValue.setText("Not available: " + e.getMessage());
        }
    }

    private static String dnsSourceLabel(String source) {
        if ("profile".equals(source)) {
            return "profile override";
        }
        if ("app".equals(source)) {
            return "application custom DNS";
        }
        if ("server".equals(source)) {
            return "server-provided";
        }
        return "automatic";
    }

    private void showDnsFeedback(String message, boolean success) {
        dnsFeedback.setText(message);
        dnsFeedback.setTextColor(color(success ? R.color.status_success : R.color.status_error));
        dnsFeedback.setVisibility(View.VISIBLE);
    }

    private void onConnectClicked() {
        TunnelState.Snapshot snapshot = TunnelState.get();
        if (TunnelState.isActive(snapshot.status)) {
            startService(new Intent(this, UpnVpnService.class).setAction(UpnVpnService.ACTION_DISCONNECT));
            return;
        }
        Profile profile = store.active();
        if (profile == null) {
            selectTab(1);
            setConfigFeedback("Import a upn://v2 configuration first.", false);
            return;
        }
        if (!profile.isV2()) {
            selectTab(1);
            setConfigFeedback("This is an old upn://v1 profile, which is no longer supported. Reissue a upn://v2 profile from the server and import it again.", false);
            return;
        }
        maybeRequestNotificationsThenConnect();
    }

    private void maybeRequestNotificationsThenConnect() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            pendingConnect = true;
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATIONS);
            return;
        }
        requestVpnConsentOrStart();
    }

    private void requestVpnConsentOrStart() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            pendingConnect = true;
            startActivityForResult(consent, REQ_VPN);
            return;
        }
        startConnectService();
    }

    private void startConnectService() {
        Intent intent = new Intent(this, UpnVpnService.class).setAction(UpnVpnService.ACTION_CONNECT);
        startForegroundService(intent);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_NOTIFICATIONS) {
            pendingConnect = false;
            requestVpnConsentOrStart();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            pendingConnect = false;
            if (resultCode == RESULT_OK) {
                startConnectService();
            } else {
                Toast.makeText(this, "VPN permission is required to connect.", Toast.LENGTH_LONG).show();
            }
        }
    }

    private void onDiagnosticsClicked() {
        Profile profile = store.active();
        if (profile == null) {
            selectTab(1);
            setConfigFeedback("No profile selected to test.", false);
            return;
        }
        diagnosticsButton.setEnabled(false);
        diagnosticsButton.setText("Running diagnostics…");
        new Thread(() -> {
            final String result = probeEndpoint(profile.endpoint);
            runOnUiThread(() -> {
                diagnosticsButton.setEnabled(true);
                diagnosticsButton.setText("Run Diagnostics");
                rowPing.setText(result);
            });
        }, "upn-diagnostics").start();
    }

    private String probeEndpoint(String endpoint) {
        if (endpoint == null) {
            return "Invalid endpoint";
        }
        int idx = endpoint.lastIndexOf(':');
        if (idx <= 0 || idx == endpoint.length() - 1) {
            return "Invalid endpoint";
        }
        String host = endpoint.substring(0, idx).trim();
        int port;
        try {
            port = Integer.parseInt(endpoint.substring(idx + 1).trim());
        } catch (NumberFormatException e) {
            return "Invalid port";
        }
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        Socket socket = new Socket();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network[] networks = cm.getAllNetworks();
                for (Network network : networks) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                    if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        continue;
                    }
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                        try {
                            network.bindSocket(socket);
                            break;
                        } catch (IOException ignored) {
                        }
                    }
                }
            }
            long start = System.nanoTime();
            socket.connect(new InetSocketAddress(host, port), 6000);
            long ms = Math.max(1, (System.nanoTime() - start) / 1_000_000L);
            return ms + " ms";
        } catch (Exception e) {
            return "Unreachable";
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void onImportClicked() {
        final String uri = importUri.getText().toString();
        final String password = importPassword.getText().toString();
        setConfigFeedback("Decrypting configuration…", true);
        new Thread(() -> {
            try {
                final Profile profile = ProfileImporter.importUri(uri, password);
                store.save(profile);
                runOnUiThread(() -> {
                    importUri.setText("");
                    importPassword.setText("");
                    setConfigFeedback("Imported \"" + profile.name + "\".", true);
                    renderProfiles();
                    refreshHome();
                    refreshDnsForm();
                    selectTab(0);
                });
            } catch (final ProfileImporter.ImportException e) {
                runOnUiThread(() -> setConfigFeedback(e.getMessage(), false));
            } catch (final Exception e) {
                runOnUiThread(() -> setConfigFeedback("Import failed: " + e.getMessage(), false));
            }
        }, "upn-import").start();
    }

    private void setConfigFeedback(String message, boolean success) {
        configFeedback.setText(message);
        configFeedback.setTextColor(color(success ? R.color.status_success : R.color.status_error));
        configFeedback.setVisibility(View.VISIBLE);
    }

    private void renderProfiles() {
        profilesList.removeAllViews();
        List<Profile> profiles = store.list();
        Profile activeProfile = store.active();
        if (profiles.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("No profiles yet. Import a upn://v2 configuration above.");
            empty.setTextColor(color(R.color.text_muted));
            empty.setTextSize(13);
            empty.setPadding(0, dp(12), 0, 0);
            profilesList.addView(empty);
            return;
        }
        for (Profile profile : profiles) {
            boolean isActive = activeProfile != null && activeProfile.id.equals(profile.id);
            profilesList.addView(buildProfileCard(profile, isActive));
        }
    }

    private View buildProfileCard(final Profile profile, boolean active) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_card);
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardParams.topMargin = dp(12);
        card.setLayoutParams(cardParams);

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView name = new TextView(this);
        name.setText(profile.name);
        name.setTextColor(color(R.color.text_primary));
        name.setTextSize(16);
        name.setTypeface(null, Typeface.BOLD);
        titleRow.addView(name);
        if (active) {
            TextView badge = new TextView(this);
            badge.setText("ACTIVE");
            badge.setTextColor(color(R.color.accent_cyan));
            badge.setTextSize(10);
            badge.setBackgroundResource(R.drawable.bg_badge);
            badge.setPadding(dp(8), dp(2), dp(8), dp(2));
            LinearLayout.LayoutParams badgeParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            badgeParams.leftMargin = dp(8);
            titleRow.addView(badge, badgeParams);
        }
        card.addView(titleRow);

        card.addView(smallMonoText("Endpoint: " + profile.endpoint));
        if (profile.isV2()) {
            card.addView(smallMonoText("WebRTC Direct (upn://v2) • MTU " + profile.mtu));
        } else {
            card.addView(smallMonoText("Old upn://v1 profile — reissue a upn://v2 profile from the server"));
        }
        if (!profile.shortFingerprint().isEmpty()) {
            card.addView(smallMonoText("Fingerprint: " + profile.shortFingerprint()));
        }

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams actionsParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        actionsParams.topMargin = dp(10);
        actions.setLayoutParams(actionsParams);

        if (!active) {
            Button select = makeButton("Select", R.drawable.bg_primary_button, R.color.button_text_dark, true);
            select.setOnClickListener(v -> {
                store.select(profile.id);
                renderProfiles();
                refreshHome();
                refreshDnsForm();
            });
            actions.addView(select);
        }
        Button delete = makeButton("Delete", R.drawable.bg_secondary_button, R.color.text_primary, false);
        delete.setEnabled(!active);
        if (active) {
            delete.setAlpha(0.4f);
        }
        LinearLayout.LayoutParams deleteParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        if (!active) {
            deleteParams.leftMargin = dp(8);
        }
        delete.setOnClickListener(v -> confirmDelete(profile));
        actions.addView(delete, deleteParams);
        card.addView(actions);
        return card;
    }

    private void confirmDelete(final Profile profile) {
        new AlertDialog.Builder(this)
                .setTitle("Delete profile")
                .setMessage("Delete \"" + profile.name + "\"?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", (dialog, which) -> {
                    store.delete(profile.id);
                    renderProfiles();
                    refreshHome();
                    refreshDnsForm();
                })
                .show();
    }

    private TextView smallMonoText(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(color(R.color.text_muted));
        view.setTextSize(12);
        view.setTypeface(Typeface.MONOSPACE);
        view.setPadding(0, dp(4), 0, 0);
        view.setSingleLine(true);
        view.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        return view;
    }

    private Button makeButton(String text, int backgroundRes, int textColorRes, boolean bold) {
        Button button = new Button(this);
        button.setText(text);
        button.setTextSize(13);
        button.setAllCaps(false);
        button.setBackgroundResource(backgroundRes);
        button.setTextColor(color(textColorRes));
        button.setStateListAnimator(null);
        button.setMinHeight(0);
        button.setMinWidth(0);
        button.setPadding(dp(16), dp(8), dp(16), dp(8));
        if (bold) {
            button.setTypeface(null, Typeface.BOLD);
        }
        return button;
    }

    private static String formatRate(long bytesPerSecond) {
        if (bytesPerSecond < 1024) {
            return bytesPerSecond + " B/s";
        }
        double kb = bytesPerSecond / 1024.0;
        if (kb < 1024) {
            return String.format(Locale.US, "%.1f KB/s", kb);
        }
        return String.format(Locale.US, "%.2f MB/s", kb / 1024.0);
    }

    private static String formatDuration(long ms) {
        long totalSeconds = Math.max(0, ms) / 1000;
        long hours = totalSeconds / 3600;
        long minutes = (totalSeconds % 3600) / 60;
        long seconds = totalSeconds % 60;
        return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, seconds);
    }

    private int color(int resId) {
        return getResources().getColor(resId, getTheme());
    }

    private static int withAlpha(int color, int alpha) {
        return (color & 0x00FFFFFF) | ((alpha & 0xFF) << 24);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
