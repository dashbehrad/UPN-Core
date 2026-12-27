package network.upn.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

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
    private EditText manualName;
    private EditText manualEndpoint;
    private EditText manualPeer;
    private EditText manualClientId;
    private TextView configFeedback;
    private LinearLayout profilesList;

    private int activeTab = 0;
    private boolean pendingConnect = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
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
        manualName = findViewById(R.id.manualName);
        manualEndpoint = findViewById(R.id.manualEndpoint);
        manualPeer = findViewById(R.id.manualPeer);
        manualClientId = findViewById(R.id.manualClientId);
        configFeedback = findViewById(R.id.configFeedback);
        profilesList = findViewById(R.id.profilesList);

        tabHome.setOnClickListener(v -> selectTab(0));
        tabConfigs.setOnClickListener(v -> selectTab(1));
        tabSettings.setOnClickListener(v -> selectTab(2));
        connectButton.setOnClickListener(v -> onConnectClicked());
        diagnosticsButton.setOnClickListener(v -> onDiagnosticsClicked());
        findViewById(R.id.importButton).setOnClickListener(v -> onImportClicked());
        findViewById(R.id.manualAddButton).setOnClickListener(v -> onManualAddClicked());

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

    private void selectTab(int index) {
        activeTab = index;
        panelHome.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        panelConfigs.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        panelSettings.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        styleTab(tabHome, index == 0);
        styleTab(tabConfigs, index == 1);
        styleTab(tabSettings, index == 2);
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
        rowPeer.setText(profile.peerId);
        clientIdWarning.setVisibility(profile.hasClientId() ? View.GONE : View.VISIBLE);
    }

    @Override
    public void onTunnelStateChanged(TunnelState.Snapshot snapshot) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        int stateColor;
        String label;
        switch (snapshot.status) {
            case CONNECTED:
                label = "Connected";
                stateColor = color(R.color.status_success);
                break;
            case CONNECTING:
                label = "Connecting…";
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

        if (snapshot.status == TunnelState.Status.CONNECTED) {
            connectButton.setText("Disconnect");
            connectButton.setBackgroundResource(R.drawable.bg_danger_button);
            connectButton.setTextColor(Color.WHITE);
            heroProfileName.setText(snapshot.profileName);
            heroEndpoint.setText(snapshot.vpnIp.isEmpty() ? "Tunnel active" : "VPN IP " + snapshot.vpnIp);
            cardProfileName.setText(snapshot.profileName);
            headerState.setText(snapshot.vpnIp.isEmpty() ? "VPN TUNNEL" : "VPN " + snapshot.vpnIp);
        } else if (snapshot.status == TunnelState.Status.CONNECTING) {
            connectButton.setText("Cancel");
            connectButton.setBackgroundResource(R.drawable.bg_secondary_button);
            connectButton.setTextColor(color(R.color.text_primary));
            heroProfileName.setText(snapshot.profileName.isEmpty() ? "UPN" : snapshot.profileName);
            heroEndpoint.setText("Establishing tunnel…");
            headerState.setText("VPN TUNNEL");
        } else {
            connectButton.setText("Connect");
            connectButton.setBackgroundResource(R.drawable.bg_primary_button);
            connectButton.setTextColor(color(R.color.button_text_dark));
            headerState.setText("VPN TUNNEL");
            refreshHome();
        }

        if (snapshot.status == TunnelState.Status.ERROR && !snapshot.message.isEmpty()) {
            errorBanner.setText(snapshot.message);
            errorBanner.setVisibility(View.VISIBLE);
        } else {
            errorBanner.setVisibility(View.GONE);
        }

        rowPing.setText(snapshot.rttMs >= 0 ? snapshot.rttMs + " ms" : "—");
        rowPublicIp.setText(snapshot.publicIp == null || snapshot.publicIp.isEmpty() ? "—" : snapshot.publicIp);
        rowDownload.setText(formatRate(snapshot.rxSpeed));
        rowUpload.setText(formatRate(snapshot.txSpeed));
        long durationMs = snapshot.status == TunnelState.Status.CONNECTED && snapshot.connectedAt > 0
                ? Math.max(0, System.currentTimeMillis() - snapshot.connectedAt)
                : 0L;
        rowDuration.setText(formatDuration(durationMs));
    }

    private void onConnectClicked() {
        TunnelState.Snapshot snapshot = TunnelState.get();
        if (snapshot.status == TunnelState.Status.CONNECTED || snapshot.status == TunnelState.Status.CONNECTING) {
            startService(new Intent(this, UpnVpnService.class).setAction(UpnVpnService.ACTION_DISCONNECT));
            return;
        }
        Profile profile = store.active();
        if (profile == null) {
            selectTab(1);
            setConfigFeedback("Import a upn:// configuration first, or add a profile manually.", false);
            return;
        }
        if (!profile.hasClientId()) {
            selectTab(1);
            setConfigFeedback("This profile has no Client ID. Import your configuration URI with its password, or add a profile with a Client ID.", false);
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
                    selectTab(0);
                });
            } catch (final ProfileImporter.ImportException e) {
                runOnUiThread(() -> setConfigFeedback(e.getMessage(), false));
            } catch (final Exception e) {
                runOnUiThread(() -> setConfigFeedback("Import failed: " + e.getMessage(), false));
            }
        }, "upn-import").start();
    }

    private void onManualAddClicked() {
        String name = manualName.getText().toString().trim();
        String endpoint = manualEndpoint.getText().toString().trim();
        String peer = manualPeer.getText().toString().trim();
        String clientId = manualClientId.getText().toString().trim();
        if (name.isEmpty()) {
            setConfigFeedback("Enter a profile name.", false);
            return;
        }
        if (endpoint.isEmpty() || !endpoint.contains(":")) {
            setConfigFeedback("Enter a server endpoint as host:port.", false);
            return;
        }
        if (peer.isEmpty()) {
            setConfigFeedback("Enter the server Peer ID (peer-...).", false);
            return;
        }
        if (clientId.isEmpty()) {
            setConfigFeedback("Enter the Client ID issued by your server.", false);
            return;
        }
        Profile profile = new Profile();
        profile.id = UUID.randomUUID().toString();
        profile.name = name;
        profile.endpoint = endpoint;
        profile.peerId = peer;
        profile.clientId = clientId;
        profile.createdAt = System.currentTimeMillis();
        store.save(profile);
        manualName.setText("");
        manualEndpoint.setText("");
        manualPeer.setText("");
        manualClientId.setText("");
        setConfigFeedback("Added \"" + name + "\".", true);
        renderProfiles();
        refreshHome();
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
            empty.setText("No profiles yet. Import a upn:// configuration above, or add one manually.");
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
        card.addView(smallMonoText(profile.hasClientId()
                ? "Client ID: " + shortId(profile.clientId)
                : "Client ID: missing"));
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

    private static String shortId(String id) {
        if (id == null) {
            return "";
        }
        if (id.length() <= 13) {
            return id;
        }
        return id.substring(0, 8) + "…" + id.substring(id.length() - 4);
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
