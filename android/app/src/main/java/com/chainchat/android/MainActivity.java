package com.chainchat.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Environment;
import android.os.Looper;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.JavascriptInterface;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import android.util.Base64;
import org.json.JSONObject;

/** Local-only WebView shell: no system browser; the UI matches the desktop edition */
public class MainActivity extends Activity {
    private WebView web;
    private TextView loading;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean loaded = false;
    private boolean isForeground = false;
    private static final String MSG_CHANNEL = "chainchat_messages";
    private static final int REQ_SAVE = 1001;
    private static final int REQ_FILES = 1002;
    private static final int REQ_CERT = 1003;
    private byte[] pendingData;
    private String pendingName = "";
    private ValueCallback<Uri[]> pendingFiles;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.rgb(7, 10, 16));

        web = new WebView(this);
        web.setBackgroundColor(Color.rgb(7, 10, 16));
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setAllowFileAccess(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        if (Build.VERSION.SDK_INT >= 21) s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                if (url == null) return true;
                // The local UI stays in the WebView; external links such as update downloads go to the system browser.
                if (url.startsWith("http://127.0.0.1:") || url.startsWith("http://localhost:")) {
                    return false;
                }
                if (url.startsWith("http://") || url.startsWith("https://")) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                    } catch (Exception ignored) {
                        Toast.makeText(MainActivity.this, "No browser available", Toast.LENGTH_SHORT).show();
                    }
                    return true;
                }
                return true;
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> cb,
                                             WebChromeClient.FileChooserParams params) {
                if (pendingFiles != null) {
                    pendingFiles.onReceiveValue(null);
                    pendingFiles = null;
                }
                pendingFiles = cb;
                Intent intent = documentIntent("Choose file");
                if (params != null && params.getMode() == WebChromeClient.FileChooserParams.MODE_OPEN_MULTIPLE) {
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                }
                try {
                    startActivityForResult(intent, REQ_FILES);
                    return true;
                } catch (Exception e) {
                    pendingFiles = null;
                    toast("Could not open file picker: " + e.getMessage());
                    return false;
                }
            }

            @Override
            public boolean onJsAlert(WebView view, String url, String message,
                                     final JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle("ChainChat")
                        .setMessage(message)
                        .setPositiveButton(android.R.string.ok,
                                (d, w) -> result.confirm())
                        .setOnCancelListener(d -> result.cancel())
                        .create().show();
                return true;
            }

            @Override
            public boolean onJsConfirm(WebView view, String url, String message,
                                       final JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle("ChainChat")
                        .setMessage(message)
                        .setPositiveButton(android.R.string.ok,
                                (d, w) -> result.confirm())
                        .setNegativeButton(android.R.string.cancel,
                                (d, w) -> result.cancel())
                        .setOnCancelListener(d -> result.cancel())
                        .create().show();
                return true;
            }

            @Override
            public boolean onJsPrompt(WebView view, String url, String message,
                                      String defaultValue, final JsPromptResult result) {
                final EditText input = new EditText(MainActivity.this);
                input.setText(defaultValue == null ? "" : defaultValue);
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle("ChainChat")
                        .setMessage(message)
                        .setView(input)
                        .setPositiveButton(android.R.string.ok,
                                (d, w) -> result.confirm(input.getText().toString()))
                        .setNegativeButton(android.R.string.cancel,
                                (d, w) -> result.cancel())
                        .setOnCancelListener(d -> result.cancel())
                        .create().show();
                return true;
            }
        });
        web.addJavascriptInterface(new AndroidBridge(), "CCAndroid");
        web.setVisibility(View.GONE);
        root.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        loading = new TextView(this);
        loading.setText("Starting node...");
        loading.setTextColor(Color.rgb(160, 180, 195));
        loading.setTextSize(15);
        loading.setGravity(android.view.Gravity.CENTER);
        root.addView(loading, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);
        startNodeService();
        requestNotificationPermission();
        pollPort();
    }

    private void startNodeService() {
        Intent i = new Intent(this, NodeService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i);
        else startService(i);
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 7);
        }
    }

    private void pollPort() {
        if (loaded) return;
        int p = NodeService.getPort();
        if (p > 0) {
            loaded = true;
            web.setVisibility(View.VISIBLE);
            loading.setVisibility(View.GONE);
            web.loadUrl("http://127.0.0.1:" + p + "/");
            return;
        }
        String err = NodeService.getLastError();
        if (err != null) loading.setText("Node failed to start:\n" + err);
        ui.postDelayed(this::pollPort, 400);
    }

    private Intent documentIntent(String title) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        i.putExtra(Intent.EXTRA_TITLE, title);
        return i;
    }

    /** Lets the page save certificates / chat files; ask=1 shows the system "save as" panel so the user picks a folder */
    private class AndroidBridge {
        /** Called when the page detects a new message; no interruption in the foreground, a system notification in the background. */
        @JavascriptInterface
        public void notifyMessage(String title, String body) {
            if (isForeground) return;
            runOnUiThread(() -> showMessageNotification(title, body));
        }

        /** Android WebView file inputs do not pop up, so a native picker reads the certificate and fills the page back in */
        @JavascriptInterface
        public void pickCert() {
            runOnUiThread(() -> {
                try {
                    startActivityForResult(documentIntent("Choose a ChainChat certificate"), REQ_CERT);
                } catch (Exception e) {
                    toast("Could not open file picker: " + e.getMessage());
                }
            });
        }

        @JavascriptInterface
        public void saveFile(String name, String b64, String ask) {
            runOnUiThread(() -> {
                try {
                    byte[] data = Base64.decode(b64, Base64.DEFAULT);
                    if ("1".equals(ask)) {
                        pendingData = data;
                        pendingName = name == null ? "chainchat" : name;
                        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                        i.addCategory(Intent.CATEGORY_OPENABLE);
                        i.setType("application/octet-stream");
                        i.putExtra(Intent.EXTRA_TITLE, pendingName);
                        try {
                            startActivityForResult(i, REQ_SAVE);
                        } catch (Exception pickerError) {
                            /* A few ROMs lack the system save panel: write to Downloads so the certificate is at least saved */
                            String path = saveToDownloads(pendingName, pendingData);
                            toast("System save panel unavailable; saved to " + path);
                            callback(true, path);
                            pendingData = null;
                            pendingName = "";
                        }
                    } else {
                        String path = saveToDownloads(name == null ? "chainchat" : name, data);
                        toast("Saved to " + path);
                        callback(true, path);
                    }
                } catch (Exception e) {
                    toast("Save failed: " + e.getMessage());
                    callback(false, "");
                }
            });
        }
        /* ---- Streaming save: append in chunks instead of decoding the whole base64 payload ---- 
         * When receiving a chat file, JS passes base64 shards batch by batch and Java writes the stream directly,
         * so peak memory is one batch (<=16 shards) and large files no longer fail on 3x base64 overhead.
         * Android 10+ writes to public Download/ChainChat (visible in file managers); older versions use the app download dir. */
        private OutputStream saveStream = null;
        private Uri saveUri = null;
        private File saveFileRef = null;
        private String saveCurPath = "";

        @JavascriptInterface
        public String beginSave(String name) {
            try {
                abortSaveInternal();
                String nm = (name == null || name.trim().isEmpty()) ? "chainchat.bin" : name.trim();
                nm = nm.replace("/", "_").replace("\\", "_");
                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues v = new ContentValues();
                    v.put(MediaStore.Downloads.DISPLAY_NAME, nm);
                    v.put(MediaStore.Downloads.MIME_TYPE, mimeOf(nm));
                    v.put(MediaStore.Downloads.RELATIVE_PATH,
                          Environment.DIRECTORY_DOWNLOADS + "/ChainChat");
                    saveUri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                    if (saveUri == null) throw new Exception("Could not create the download file");
                    saveStream = getContentResolver().openOutputStream(saveUri, "w");
                    if (saveStream == null) throw new Exception("Could not write the download file");
                    saveFileRef = null;
                    saveCurPath = "Download/ChainChat/" + nm;
                } else {
                    File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                    if (dir == null) dir = getFilesDir();
                    if (!dir.exists()) dir.mkdirs();
                    File f = new File(dir, nm);
                    saveStream = new FileOutputStream(f);
                    saveFileRef = f;
                    saveUri = null;
                    saveCurPath = f.getAbsolutePath();
                }
                return "{\"ok\":true}";
            } catch (Exception e) {
                abortSaveInternal();
                return "{\"ok\":false,\"error\":\""
                        + jsEscape(e.getMessage() == null ? "Cannot create file" : e.getMessage()) + "\"}";
            }
        }

        @JavascriptInterface
        public String appendSave(String b64) {
            try {
                if (saveStream == null) throw new Exception("No open save");
                byte[] d = Base64.decode(b64, Base64.DEFAULT);
                saveStream.write(d);
                return "{\"ok\":true}";
            } catch (Exception e) {
                return "{\"ok\":false,\"error\":\""
                        + jsEscape(e.getMessage() == null ? "Write failed" : e.getMessage()) + "\"}";
            }
        }

        @JavascriptInterface
        public String finishSave() {
            try {
                if (saveStream == null) throw new Exception("No open save");
                saveStream.close();
                saveStream = null;
                final String path = saveCurPath;
                saveUri = null;
                saveFileRef = null;
                saveCurPath = "";
                runOnUiThread(() -> toast("Saved to " + path));
                return "{\"ok\":true,\"path\":\"" + jsEscape(path) + "\"}";
            } catch (Exception e) {
                abortSaveInternal();
                return "{\"ok\":false,\"error\":\""
                        + jsEscape(e.getMessage() == null ? "Save failed" : e.getMessage()) + "\"}";
            }
        }

        @JavascriptInterface
        public void abortSave() {
            abortSaveInternal();
        }

        /** Open a saved chat file: SDK29+ looks up the Uri by name in public Downloads and hands it to a viewer;
         *  older versions write to the app-private dir, unreadable by other apps, so only the path is shown. */
        @JavascriptInterface
        public void openFile(String path, String name) {
            final String rel = path == null ? "" : path.trim();
            String fname = name == null ? "" : name.trim();
            if (fname.isEmpty() && !rel.isEmpty()) {
                int slash = rel.lastIndexOf('/');
                fname = slash >= 0 ? rel.substring(slash + 1) : rel;
            }
            final String fileName = fname;
            runOnUiThread(() -> {
                try {
                    if (Build.VERSION.SDK_INT >= 29) {
                        Uri uri = queryDownloadUri(fileName);
                        if (uri == null) {
                            toast("Saved to " + rel);
                            return;
                        }
                        Intent i = new Intent(Intent.ACTION_VIEW);
                        i.setDataAndType(uri, mimeOf(fileName));
                        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                                | Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(i);
                    } else {
                        toast("Saved to " + rel);
                    }
                } catch (Exception e) {
                    toast("Cannot open file: " + e.getMessage());
                }
            });
        }

        private Uri queryDownloadUri(String name) {
            if (name == null || name.isEmpty()) return null;
            try (Cursor c = getContentResolver().query(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    new String[]{MediaStore.Downloads._ID},
                    MediaStore.Downloads.DISPLAY_NAME + " = ?",
                    new String[]{name}, null)) {
                if (c != null && c.moveToFirst()) {
                    long id = c.getLong(0);
                    return MediaStore.Downloads.EXTERNAL_CONTENT_URI.buildUpon()
                            .appendPath(String.valueOf(id)).build();
                }
            } catch (Exception ignored) {}
            return null;
        }

        private void abortSaveInternal() {
            try { if (saveStream != null) saveStream.close(); } catch (Exception ignored) {}
            saveStream = null;
            try { if (saveUri != null) getContentResolver().delete(saveUri, null, null); }
            catch (Exception ignored) {}
            saveUri = null;
            try { if (saveFileRef != null && saveFileRef.exists()) saveFileRef.delete(); }
            catch (Exception ignored) {}
            saveFileRef = null;
            saveCurPath = "";
        }

        /** Installer download: HttpURLConnection inside the app pulls the local node proxy and streams to public Downloads.
         *  The system DownloadManager cannot be used: on Android 10+ each app has its own network namespace and the
         *  download service cannot reach this process's 127.0.0.1 loopback, producing empty files or errors read as DRM. */
        @JavascriptInterface
        public void downloadUpdate(String url, String name) {
            downloadUpdateChecked(url, name, "", "");
        }

        /** Installer download with manifest verification.
         *  size / sha256 come from the node-published installer manifest. The file is first reserved as pending
         *  in MediaStore: incomplete files never show up in download managers, so users cannot tap a half package
         *  and hit a parse error. Once all bytes arrive, four checks run: length + SHA-256 + PK header + EOCD tail,
         *  and only when all pass is it promoted and the installer launched. */
        @JavascriptInterface
        public void downloadUpdateChecked(String url, String name, String sizeStr, String shaStr) {
            final String fileName = (name == null || name.trim().isEmpty())
                    ? "ChainChat-update.bin" : name.trim().replace("/", "_").replace("\\", "_");
            long parsed = 0;
            try { parsed = Long.parseLong(String.valueOf(sizeStr == null ? "" : sizeStr).trim()); }
            catch (Exception ignored) {}
            final long wantSize = parsed;
            final String wantSha = (shaStr == null ? "" : shaStr.trim().toLowerCase());
            final String target = url;
            new Thread(() -> {
                HttpURLConnection conn = null;
                Uri mediaUri = null;
                File fallback = null;
                try {
                    conn = (HttpURLConnection) new URL(target).openConnection();
                    conn.setConnectTimeout(15000);
                    conn.setReadTimeout(60000);
                    conn.setInstanceFollowRedirects(true);
                    conn.setRequestMethod("GET");
                    int code = conn.getResponseCode();
                    if (code < 200 || code >= 300) throw new Exception("HTTP " + code);
                    final long total = conn.getContentLength();

                    boolean apk = fileName.toLowerCase().endsWith(".apk");
                    String mime = apk ? "application/vnd.android.package-archive" : mimeOf(fileName);
                    OutputStream out;
                    if (Build.VERSION.SDK_INT >= 29) {
                        // Delete old entries with the same name (including a half package from an interrupted run and "(1)" copies):
                        // this avoids MediaStore renaming and users tapping a broken file.
                        deleteDownloadEntries(fileName);
                        ContentValues v = new ContentValues();
                        v.put(MediaStore.Downloads.DISPLAY_NAME, fileName);
                        v.put(MediaStore.Downloads.MIME_TYPE, mime);
                        v.put(MediaStore.Downloads.RELATIVE_PATH,
                                Environment.DIRECTORY_DOWNLOADS + "/ChainChat");
                        v.put(MediaStore.Downloads.IS_PENDING, 1);
                        mediaUri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                        if (mediaUri == null) throw new Exception("Could not create the download file");
                        out = getContentResolver().openOutputStream(mediaUri, "w");
                        if (out == null) throw new Exception("Could not write the download file");
                    } else {
                        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                        if (dir == null) dir = getFilesDir();
                        if (!dir.exists()) dir.mkdirs();
                        fallback = new File(dir, fileName);
                        out = new FileOutputStream(fallback);
                        mediaUri = null;
                    }

                    java.security.MessageDigest digest = null;
                    try { digest = java.security.MessageDigest.getInstance("SHA-256"); }
                    catch (Exception ignored) {}
                    long written = 0;
                    long lastReport = 0;
                    long lastReportMs = 0;
                    byte[] head = new byte[4];
                    int headFill = 0;
                    // Keep the last 64KB rolling: judge the EOCD locally afterwards instead of re-reading the
                    // file through MediaStore (pending reads are unreliable).
                    final int TAIL = 64 * 1024;
                    byte[] tail = new byte[TAIL];
                    int tailLen = 0;
                    try (InputStream in = conn.getInputStream(); OutputStream o = out) {
                        byte[] buf = new byte[64 * 1024];
                        int n;
                        while ((n = in.read(buf)) != -1) {
                            if (headFill < 4) {
                                int need = Math.min(4 - headFill, n);
                                System.arraycopy(buf, 0, head, headFill, need);
                                headFill += need;
                            }
                            o.write(buf, 0, n);
                            if (digest != null) digest.update(buf, 0, n);
                            if (n >= TAIL) {
                                System.arraycopy(buf, n - TAIL, tail, 0, TAIL);
                                tailLen = TAIL;
                            } else {
                                int keep = Math.min(tailLen, TAIL - n);
                                if (keep > 0) System.arraycopy(tail, tailLen - keep, tail, 0, keep);
                                System.arraycopy(buf, 0, tail, keep, n);
                                tailLen = keep + n;
                            }
                            written += n;
                            // Throttle progress callbacks to every 256KB or 0.7s, avoiding frequent evaluateJavascript.
                            long now = System.currentTimeMillis();
                            if (written - lastReport >= 256 * 1024 || now - lastReportMs >= 700) {
                                lastReport = written;
                                lastReportMs = now;
                                reportUpdateProgress(written, total > 0 ? total : wantSize);
                            }
                        }
                        o.flush();
                    }
                    if (written <= 0) throw new Exception("Empty download");
                    // The length must equal the manifest total: on a cross-network chunk interruption or reset,
                    // a short tail leaves the installer unable to find the ZIP central directory and it reports a parse error.
                    long need = wantSize > 0 ? wantSize : total;
                    if (need > 0 && written != need) {
                        throw new Exception("Download incomplete: " + written + " / " + need + " bytes");
                    }
                    // An apk must be a ZIP(PK) file; error responses (HTML/JSON/empty) are rejected here,
                    // avoiding files the installer cannot read and treats as DRM.
                    if (apk && headFill >= 4
                            && !(head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4)) {
                        throw new Exception("Downloaded file is not a valid APK");
                    }
                    if (apk && !zipTailHasEocd(tail, tailLen)) {
                        throw new Exception("Update package is incomplete, please download again");
                    }
                    // Length and tail may match while the content is misordered or made of bad blocks; since the manifest
                    // gives SHA-256, verify it and delete/redownload rather than hand a bad package to the installer.
                    if (!wantSha.isEmpty() && digest != null) {
                        String got = hexLower(digest.digest());
                        if (!got.equals(wantSha)) {
                            throw new Exception("Update package checksum mismatch ("
                                    + got.substring(0, Math.min(12, got.length())) + ")");
                        }
                    }
                    // Written to the end while pending; verify the final byte count on disk before promoting.
                    if (mediaUri != null) {
                        long disk = queryDownloadSize(mediaUri);
                        if (need > 0 && disk > 0 && disk != need) {
                            throw new Exception("Update package size mismatch on disk: " + disk + " / " + need);
                        }
                        ContentValues done = new ContentValues();
                        done.put(MediaStore.Downloads.IS_PENDING, 0);
                        getContentResolver().update(mediaUri, done, null, null);
                    }
                    reportUpdateProgress(written, need > 0 ? need : written);
                    final Uri uriFinal = mediaUri;
                    final File fallbackFinal = fallback;
                    runOnUiThread(() -> onUpdateDownloaded(fileName, mime, uriFinal, fallbackFinal));
                } catch (Exception e) {
                    if (mediaUri != null) {
                        try { getContentResolver().delete(mediaUri, null, null); } catch (Exception ignored) {}
                    }
                    if (fallback != null && fallback.exists()) fallback.delete();
                    final String msg = e.getMessage();
                    reportUpdateFailed(msg);
                    runOnUiThread(() -> toast("Download failed: " + msg));
                } finally {
                    if (conn != null) conn.disconnect();
                }
            }).start();
        }

        /** Installer download done: an apk launches the system installer; other types only report the location. */
        private void onUpdateDownloaded(String fileName, String mime, Uri uri, File fallback) {
            boolean apk = fileName.toLowerCase().endsWith(".apk");
            if (!apk) {
                toast("Download finished: Downloads/ChainChat/" + fileName);
                return;
            }
            // SDK 29+ uses the MediaStore Uri; older versions write to the app-private dir, unreadable by external installers, so only the path is shown.
            Uri installUri = (Build.VERSION.SDK_INT >= 29) ? uri : null;
            if (installUri == null) {
                toast("Saved to Downloads/ChainChat/" + fileName + ". Tap it in Files to install.");
                return;
            }
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setDataAndType(installUri, "application/vnd.android.package-archive");
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            try {
                startActivity(i);
                toast("Download finished. Install the update; the old version closes and the new version opens at the login screen.");
                // Leave the old UI before the installer: the system replaces the app and the new version returns to sign-in.
                MainActivity.this.finish();
            } catch (Exception e) {
                toast("Saved to Downloads/ChainChat/" + fileName + ". Tap it in Files to install.");
            }
        }

    }

    private void showMessageNotification(String title, String body) {
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm == null) return;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                NotificationChannel ch = new NotificationChannel(MSG_CHANNEL, "Chat messages",
                        NotificationManager.IMPORTANCE_HIGH);
                ch.setDescription("New ChainChat messages");
                ch.enableVibration(true);
                nm.createNotificationChannel(ch);
            }
            Intent open = new Intent(this, MainActivity.class);
            open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0));
            Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? new Notification.Builder(this, MSG_CHANNEL) : new Notification.Builder(this);
            b.setContentTitle(title == null || title.isEmpty() ? "ChainChat" : title)
                    .setContentText(body == null ? "" : body)
                    .setSmallIcon(R.drawable.ic_stat_chain)
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setOnlyAlertOnce(false);
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) b.setPriority(Notification.PRIORITY_HIGH);
            int id = 1000 + (int) (System.currentTimeMillis() % 100000);
            nm.notify(id, b.build());
        } catch (Throwable ignored) {
        }
    }

    private String saveToDownloads(String name, byte[] data) throws Exception {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues v = new ContentValues();
            v.put(MediaStore.Downloads.DISPLAY_NAME, name);
            v.put(MediaStore.Downloads.MIME_TYPE, mimeOf(name));
            v.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ChainChat");
            Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
            if (uri == null) throw new Exception("Could not create the download file");
            try (OutputStream os = getContentResolver().openOutputStream(uri, "w")) {
                if (os == null) throw new Exception("Could not write the download file");
                os.write(data);
            }
            return "Download/ChainChat/" + name;
        }
        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) dir = getFilesDir();
        if (!dir.exists()) dir.mkdirs();
        File f = new File(dir, name);
        try (FileOutputStream os = new FileOutputStream(f)) { os.write(data); }
        return f.getAbsolutePath();
    }

    private String mimeOf(String name) {
        String n = name.toLowerCase();
        if (n.endsWith(".json")) return "application/json";
        if (n.endsWith(".png")) return "image/png";
        if (n.endsWith(".jpg") || n.endsWith(".jpeg")) return "image/jpeg";
        if (n.endsWith(".txt") || n.endsWith(".md")) return "text/plain";
        if (n.endsWith(".apk")) return "application/vnd.android.package-archive";
        return "application/octet-stream";
    }

    /** Delete old same-name entries in Download/ChainChat (including MediaStore " (1)" " (2)" copies),
     *  so half packages and duplicates never appear in download managers ready to be tapped. */
    private void deleteDownloadEntries(String fileName) {
        try {
            int dot = fileName.lastIndexOf('.');
            String stem = dot > 0 ? fileName.substring(0, dot) : fileName;
            String ext = dot > 0 ? fileName.substring(dot) : "";
            String sel = MediaStore.Downloads.DISPLAY_NAME + " = ? OR "
                    + MediaStore.Downloads.DISPLAY_NAME + " LIKE ?";
            String[] args = {fileName, stem + " (%" + ext};
            try (Cursor c = getContentResolver().query(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    new String[]{MediaStore.Downloads._ID}, sel, args, null)) {
                while (c != null && c.moveToNext()) {
                    Uri u = MediaStore.Downloads.EXTERNAL_CONTENT_URI.buildUpon()
                            .appendPath(String.valueOf(c.getLong(0))).build();
                    try { getContentResolver().delete(u, null, null); } catch (Exception ignored) {}
                }
            }
        } catch (Exception ignored) {}
    }

    /** Query the actual on-disk byte count of a MediaStore entry; -1 when unknown. */
    private long queryDownloadSize(Uri uri) {
        if (uri == null) return -1;
        try (Cursor c = getContentResolver().query(
                uri, new String[]{MediaStore.Downloads.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst()) return c.getLong(0);
        } catch (Exception ignored) {}
        return -1;
    }

    /** Find the ZIP end-of-central-directory record EOCD (PK\x05\x06) in the rolling tail bytes. */
    private boolean zipTailHasEocd(byte[] tail, int len) {
        if (tail == null || len < 4) return false;
        for (int i = len - 4; i >= 0; i--) {
            if ((tail[i] & 0xff) == 0x50 && (tail[i + 1] & 0xff) == 0x4b
                    && (tail[i + 2] & 0xff) == 0x05 && (tail[i + 3] & 0xff) == 0x06) return true;
        }
        return false;
    }

    private static String hexLower(byte[] data) {
        if (data == null) return "";
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(Character.forDigit((b >> 4) & 0xf, 16));
            sb.append(Character.forDigit(b & 0xf, 16));
        }
        return sb.toString();
    }

    private String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null && !n.isEmpty()) return n;
            }
        } catch (Exception ignored) {}
        String last = uri.getLastPathSegment();
        return last == null ? "certificate.ccert" : last;
    }

    private String readBase64(Uri uri) throws Exception {
        try (InputStream is = getContentResolver().openInputStream(uri)) {
            if (is == null) throw new Exception("Could not read the selected file");
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
            return Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP);
        }
    }

    private void callbackCert(String name, String content) {
        if (web == null) return;
        String js = "window.ccCertPicked && window.ccCertPicked("
                + JSONObject.quote(name == null ? "" : name) + ","
                + JSONObject.quote(content == null ? "" : content) + ");";
        web.evaluateJavascript(js, null);
    }

    private void callback(boolean ok, String path) {
        if (web == null) return;
        String js = "window.ccCertSaved && window.ccCertSaved(" + (ok ? "true" : "false") + ",\"" + jsEscape(path) + "\");";
        web.evaluateJavascript(js, null);
    }

    /** Installer download progress callback: loaded bytes and total bytes (-1/0 meaning unknown length). */
    private void reportUpdateProgress(final long loaded, final long total) {
        if (web == null) return;
        ui.post(() -> {
            if (web == null) return;
            web.evaluateJavascript("window.__ccUpdateProgress && window.__ccUpdateProgress("
                    + loaded + "," + total + ");", null);
        });
    }

    /** Installer download failure callback; the front end reports it on the progress card and refreshes the list. */
    private void reportUpdateFailed(final String msg) {
        if (web == null) return;
        ui.post(() -> {
            if (web == null) return;
            web.evaluateJavascript("window.__ccUpdateFailed && window.__ccUpdateFailed("
                    + JSONObject.quote(msg == null ? "" : msg) + ");", null);
        });
    }

    private static String jsEscape(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILES) {
            Uri[] uris = null;
            if (resultCode == RESULT_OK && data != null) {
                ClipData clip = data.getClipData();
                if (clip != null) {
                    uris = new Uri[clip.getItemCount()];
                    for (int i = 0; i < clip.getItemCount(); i++) uris[i] = clip.getItemAt(i).getUri();
                } else if (data.getData() != null) {
                    uris = new Uri[]{data.getData()};
                }
            }
            if (pendingFiles != null) pendingFiles.onReceiveValue(uris);
            pendingFiles = null;
            return;
        }
        if (requestCode == REQ_CERT) {
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                Uri uri = data.getData();
                String name = displayName(uri);
                try {
                    String content = readBase64(uri);
                    callbackCert(name, content);
                } catch (Exception e) {
                    toast("Could not read certificate: " + e.getMessage());
                    callbackCert(name, "");
                }
            }
            return;
        }
        if (requestCode != REQ_SAVE) return;
        if (resultCode == RESULT_OK && data != null && data.getData() != null && pendingData != null) {
            try {
                try (OutputStream os = getContentResolver().openOutputStream(data.getData(), "w")) {
                    if (os == null) throw new Exception("Could not write the selected file");
                    os.write(pendingData);
                }
                String path = pendingName;
                callback(true, path);
                toast("Certificate saved: " + path);
            } catch (Exception e) {
                toast("Save failed: " + e.getMessage());
                callback(false, "");
            }
        } else {
            callback(false, "");
        }
        pendingData = null;
        pendingName = "";
    }

    @Override
    protected void onResume() {
        super.onResume();
        isForeground = true;
    }

    @Override
    protected void onPause() {
        isForeground = false;
        super.onPause();
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack();
        else moveTaskToBack(true);
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        if (pendingFiles != null) { pendingFiles.onReceiveValue(null); pendingFiles = null; }
        if (web != null) {
            web.stopLoading();
            web.destroy();
        }
        super.onDestroy();
    }
}
