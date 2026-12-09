package com.chainchat.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.util.Log;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

/** Foreground service: keeps the phone running as a standalone node, with the WebView reaching the Python service in this process over 127.0.0.1 */
public class NodeService extends Service {
    private static final String TAG = "ChainChatNode";
    private static final String CHANNEL = "chainchat_node";
    private static final int NOTIF_ID = 41;
    public static final String ACTION_STOP = "com.chainchat.android.STOP";

    private static volatile int port = 0;
    private static volatile String lastError = null;
    private static volatile boolean pythonStarted = false;

    private Thread worker;
    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private WifiManager.MulticastLock multicastLock;

    public static int getPort() { return port; }
    public static String getLastError() { return lastError; }

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
        startForeground(NOTIF_ID, buildNotification("Starting node..."));
        acquireLocks();
        worker = new Thread(this::runPython, "chainchat-python");
        worker.start();
    }

    private void runPython() {
        try {
            synchronized (NodeService.class) {
                if (!pythonStarted) {
                    Python.start(new AndroidPlatform(getApplicationContext()));
                    pythonStarted = true;
                }
            }
            PyObject boot = Python.getInstance().getModule("android_boot");
            String dataDir = getFilesDir().getAbsolutePath() + "/data";
            int p = Integer.parseInt(boot.callAttr("start", dataDir).toString());
            port = p;
            lastError = null;
            updateNotification("Node running · UI " + p);
            Log.i(TAG, "node ready on " + p);
        } catch (Throwable t) {
            lastError = String.valueOf(t.getMessage());
            port = 0;
            Log.e(TAG, "node start failed", t);
            updateNotification("Node failed to start");
        }
    }

    private void acquireLocks() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ChainChat::node");
            wakeLock.acquire();
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "ChainChat::wifi");
                wifiLock.acquire();
                multicastLock = wm.createMulticastLock("ChainChat::multicast");
                multicastLock.setReferenceCounted(false);
                multicastLock.acquire();
            }
        } catch (Throwable ignored) {
        }
    }

    private void releaseLocks() {
        try { if (multicastLock != null && multicastLock.isHeld()) multicastLock.release(); } catch (Throwable ignored) {}
        try { if (wifiLock != null && wifiLock.isHeld()) wifiLock.release(); } catch (Throwable ignored) {}
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); } catch (Throwable ignored) {}
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "ChainChat node", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Keep this phone node online");
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0));
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        b.setContentTitle("ChainChat")
                .setContentText(text)
                .setSmallIcon(R.drawable.ic_stat_chain)
                .setContentIntent(pi)
                .setOngoing(true);
        return b.build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        releaseLocks();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }
}
