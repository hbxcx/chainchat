// ChainChat · macOS native window shell
// WKWebView hosts the local UI while the Python node runs in the background; no browser is opened.

import AppKit
import WebKit
import CoreImage
import UniformTypeIdentifiers
import UserNotifications

let appSupportURL: URL = {
    let fm = FileManager.default
    let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
    // The admin and public editions must use different data directories on one machine:
    // otherwise both processes read the same node.identity, share a node ID and UDP discovery skips
    // each other as "self", so accounts registered on the public edition never reach the admin node.
    var folder = "ChainChat"
    if let resources = Bundle.main.resourceURL {
        let edFile = resources.appendingPathComponent("app/chainchat/edition.txt")
        if let text = try? String(contentsOf: edFile, encoding: .utf8),
           text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "client" {
            folder = "ChainChat-Public"
        }
    }
    let dir = base.appendingPathComponent(folder, isDirectory: true)
    try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
}()

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, NSWindowDelegate, WKScriptMessageHandler, UNUserNotificationCenterDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    var backend: Process?
    var portValue: Int?
    var lanURL: String?
    var phonePanel: NSWindow?
    var stdoutBuffer = ""
    var stderrTail: [String] = []
    var hasLoadedUI = false
    var stopping = false
    var relaunchCount = 0
    var navRetryCount = 0
    var logHandle: FileHandle?
    var logBytes: UInt64 = 0
    static let logMaxBytes: UInt64 = 5 * 1024 * 1024

    // MARK: - Lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Single instance: a second double-click activates the existing window without starting another node
        let bundleID = Bundle.main.bundleIdentifier ?? "com.chainchat.desktop"
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
            .filter { $0 != NSRunningApplication.current }
        if let other = others.first {
            other.activate(options: [.activateIgnoringOtherApps])
            NSApp.terminate(nil)
            return
        }
        buildMenu()
        buildWindow()
        launchBackend()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        stopBackend()
    }

    func windowWillClose(_ notification: Notification) {
        stopBackend()
    }

    // MARK: - Window

    func buildWindow() {
        let rect = NSRect(x: 0, y: 0, width: 1180, height: 840)
        window = NSWindow(contentRect: rect,
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "ChainChat"
        window.minSize = NSSize(width: 940, height: 620)
        window.titlebarAppearsTransparent = true
        window.backgroundColor = NSColor(calibratedRed: 0.027, green: 0.039, blue: 0.063, alpha: 1)
        window.center()
        window.setFrameAutosaveName("ChainChatMainWindow")
        window.delegate = self

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        let userContent = WKUserContentController()
        userContent.add(self, name: "saveFile")
        userContent.add(self, name: "setOnboarded")
        userContent.add(self, name: "openExternal")
        userContent.add(self, name: "installAndQuit")
        userContent.add(self, name: "revealFile")
        userContent.add(self, name: "notifyMessage")
        // The file panel must know which <input type=file> triggered it. When WKWebView shows the panel,
        // document.activeElement may not be that input (the click landed on a wrapping label/button),
        // and without accept everything in the directory is listed. So remember the accept of the
        // most recently clicked file input at click time and read it when the panel opens.
        userContent.addUserScript(WKUserScript(source: Self.fileAcceptHook,
                                               injectionTime: .atDocumentStart,
                                               forMainFrameOnly: true))
        config.userContentController = userContent
        webView = WKWebView(frame: rect, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.autoresizingMask = [.width, .height]
        if #available(macOS 12.0, *) {
            webView.underPageBackgroundColor = NSColor(calibratedRed: 0.027, green: 0.039, blue: 0.063, alpha: 1)
        }
        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        showSplash()
    }

    func showSplash() {
        let html = """
        <html><head><meta charset="utf-8"></head>
        <body style="margin:0;height:100vh;display:flex;align-items:center;justify-content:center;
          background:#070a10;color:#a9bccb;font-family:-apple-system,PingFang SC;">
          <div style="font-size:15px;letter-spacing:.5px">Starting node...</div>
        </body></html>
        """
        webView.loadHTMLString(html, baseURL: nil)
    }

    func showError(_ title: String) {
        let tail = stderrTail.suffix(18).joined(separator: "\n")
        let esc = tail.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
        let html = """
        <html><head><meta charset="utf-8"></head>
        <body style="margin:0;padding:40px;background:#070a10;color:#8ea6bb;font-family:-apple-system,PingFang SC;">
          <div style="max-width:760px;margin:0 auto">
            <h2 style="color:#ff6b7a;font-size:16px">\(title)</h2>
            <p style="font-size:12.5px;line-height:1.9;color:#a9bccd">
              ChainChat needs the built-in python3 (macOS 12 and later ship /usr/bin/python3).
              If no usable python3 is available, install it and reopen this app.
            </p>
            <pre style="white-space:pre-wrap;font-size:11.5px;line-height:1.7;background:#0b1420;
              border:1px solid #1c2a3a;border-radius:10px;padding:14px;color:#7f93a5">\(esc)</pre>
          </div></body></html>
        """
        webView.loadHTMLString(html, baseURL: nil)
    }

    // MARK: - Backend process

    func pythonCandidates() -> [String] {
        var list = ["/usr/bin/python3",
                    "/opt/homebrew/bin/python3",
                    "/usr/local/bin/python3",
                    "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"]
        let envPath = ProcessInfo.processInfo.environment["PATH"] ?? ""
        for dir in envPath.split(separator: ":") {
            list.append(String(dir) + "/python3")
        }
        return list
    }

    func findPython() -> String? {
        let fm = FileManager.default
        for path in pythonCandidates() where fm.isExecutableFile(atPath: path) {
            return path
        }
        return nil
    }

    func launchBackend() {
        guard let res = Bundle.main.resourceURL else { showError("Incomplete app bundle"); return }
        let appDir = res.appendingPathComponent("app", isDirectory: true)
        let entry = appDir.appendingPathComponent("desktop_entry.py").path

        guard FileManager.default.fileExists(atPath: entry) else { showError("Backend entry desktop_entry.py not found"); return }
        guard let python = findPython() else { showError("No usable python3 found"); return }

        let dataDir = appSupportURL.appendingPathComponent("data", isDirectory: true).path
        try? FileManager.default.createDirectory(atPath: dataDir, withIntermediateDirectories: true)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: python)
        p.currentDirectoryURL = appDir
        p.arguments = [entry, "--data-dir", dataDir, "--ui-port", "0"]
        var env = ProcessInfo.processInfo.environment
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["CHAINCHAT_DESKTOP"] = "1"
        p.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe

        // Logs are not written by default: only explicit debugging (--debug / CHAINCHAT_DEBUG=1 /
        // an enable-debug-log marker in the application support directory) writes app.log,
        // rotating to app.log.1 beyond 5MB to avoid unbounded growth.
        if debugLoggingEnabled() {
            openDebugLog()
        }

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { return }
            self?.writeDebugLog(data)
            guard let text = String(data: data, encoding: .utf8) else { return }
            DispatchQueue.main.async { self?.consume(text) }
        }
        errPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { return }
            self?.writeDebugLog(data)
            guard let text = String(data: data, encoding: .utf8) else { return }
            DispatchQueue.main.async {
                guard let self = self else { return }
                for line in text.split(separator: "\n") {
                    self.stderrTail.append(String(line))
                    if self.stderrTail.count > 60 { self.stderrTail.removeFirst() }
                }
            }
        }

        p.terminationHandler = { [weak self] proc in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if self.stopping { return }
                if self.hasLoadedUI {
                    // The backend exited abnormally (including a native SIGSEGV): never leave the stale WebView,
                    // or every fetch reports a bare "Load failed".
                    // Restart the backend after a delay and reload the UI; after 3 crashes stay on the error page.
                    self.relaunchCount += 1
                    self.hasLoadedUI = false
                    self.portValue = nil
                    if self.relaunchCount >= 3 {
                        self.showError("Node process kept exiting. Close and reopen the app.")
                        return
                    }
                    self.showSplash()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                        guard let self = self, !self.stopping else { return }
                        self.launchBackend()
                    }
                } else if proc.terminationStatus != 0 {
                    self.showError("Node process exited unexpectedly (code \(proc.terminationStatus))")
                }
            }
        }

        do {
            try p.run()
            backend = p
        } catch {
            showError("Could not start the node process")
        }
    }

    // MARK: - Debug log (off by default)

    func debugLoggingEnabled() -> Bool {
        let env = ProcessInfo.processInfo.environment["CHAINCHAT_DEBUG"] ?? ""
        if ["1", "true", "yes", "on"].contains(env.lowercased()) { return true }
        if CommandLine.arguments.contains("--debug") { return true }
        let marker = appSupportURL.appendingPathComponent("enable-debug-log")
        return FileManager.default.fileExists(atPath: marker.path)
    }

    func openDebugLog() {
        let logURL = appSupportURL.appendingPathComponent("app.log")
        let fm = FileManager.default
        if !fm.fileExists(atPath: logURL.path) {
            fm.createFile(atPath: logURL.path, contents: nil)
        }
        logHandle = try? FileHandle(forWritingTo: logURL)
        logHandle?.seekToEndOfFile()
        logBytes = (try? fm.attributesOfItem(atPath: logURL.path)[.size] as? UInt64) ?? 0
    }

    func writeDebugLog(_ data: Data) {
        guard let handle = logHandle else { return }
        handle.write(data)
        logBytes += UInt64(data.count)
        guard logBytes > AppDelegate.logMaxBytes else { return }
        // Rotation: rename the current file to app.log.1 and continue in a new empty file
        let logURL = appSupportURL.appendingPathComponent("app.log")
        let oldURL = appSupportURL.appendingPathComponent("app.log.1")
        logHandle = nil
        try? handle.close()
        try? FileManager.default.removeItem(at: oldURL)
        try? FileManager.default.moveItem(at: logURL, to: oldURL)
        openDebugLog()
    }

    func consume(_ chunk: String) {
        stdoutBuffer += chunk
        while let r = stdoutBuffer.range(of: "\n") {
            let line = String(stdoutBuffer[stdoutBuffer.startIndex..<r.lowerBound])
            stdoutBuffer.removeSubrange(stdoutBuffer.startIndex...r.lowerBound)
            if line.hasPrefix("CHAINCHAT_READY") {
                let parts = line.split(separator: " ")
                if parts.count >= 2, let port = Int(parts[1]) {
                    portValue = port
                    loadUI(port: port)
                    if ProcessInfo.processInfo.environment["CHAINCHAT_SELFTEST"] == "phone" {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                            self?.showPhonePanel()
                        }
                    }
                }
            } else if line.hasPrefix("CHAINCHAT_LAN") {
                let parts = line.split(separator: " ", maxSplits: 1)
                if parts.count >= 2 { lanURL = String(parts[1]) }
            }
        }
        if stdoutBuffer.count > 4096 { stdoutBuffer = "" }
    }

    func loadUI(port: Int) {
        let suffix = UserDefaults.standard.bool(forKey: "onboarded") ? "/?onboarded=1" : "/"
        guard !hasLoadedUI, let url = URL(string: "http://127.0.0.1:\(port)\(suffix)") else { return }
        hasLoadedUI = true
        relaunchCount = 0
        webView.load(URLRequest(url: url))
        // Self-test: with CHAINCHAT_SELFTEST=1 the page triggers one save to verify the JS->native bridge
        if ProcessInfo.processInfo.environment["CHAINCHAT_SELFTEST"] == "1" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
                self?.webView.evaluateJavaScript(
                    "window.webkit.messageHandlers.saveFile.postMessage(" +
                    "{name:'chainchat-selftest.txt', data:btoa('chainchat bridge ok')}); 'sent'"
                ) { _, _ in }
            }
        }
    }

    func stopBackend() {
        stopping = true
        guard let p = backend, p.isRunning else { return }
        clearSessionsBeforeExit()            // closing = sign out: clear sessions and certificates first
        p.terminate()                       // then SIGTERM, handled by core.stop() on the Python side
        let deadline = Date().addingTimeInterval(3)
        while p.isRunning && Date() < deadline { usleep(150_000) }
        if p.isRunning { kill(p.processIdentifier, SIGKILL) }
        backend = nil
    }

    /// Before closing/exiting, have the backend clear all session state and identity certificates (same as sign out).
    /// SIGTERM alone is unreliable: the shell SIGKILLs after 3 seconds, and a late or interrupted signal
    /// leaves old chat history and certificates on disk, which reappear on reopen.
    private func clearSessionsBeforeExit() {
        guard let port = portValue, port > 0,
              let url = URL(string: "http://127.0.0.1:\(port)/api/app/closing") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = Data("{}".utf8)
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.timeoutInterval = 2.0
        let sem = DispatchSemaphore(value: 0)
        let task = URLSession.shared.dataTask(with: req) { _, _, _ in sem.signal() }
        task.resume()
        _ = sem.wait(timeout: .now() + 2.5)
    }

    // MARK: - JS -> native file save

    func userContentController(_ userContentController: WKUserContentController,
                              didReceive message: WKScriptMessage) {
        if message.name == "setOnboarded" {
            UserDefaults.standard.set(true, forKey: "onboarded")
            return
        }
        if message.name == "notifyMessage" {
            guard let body = message.body as? [String: Any] else { return }
            let title = (body["title"] as? String) ?? "ChainChat"
            let text = (body["body"] as? String) ?? ""
            postSystemNotification(title: title, text: text)
            return
        }
        if message.name == "openExternal" {
            guard let body = message.body as? [String: Any],
                  let raw = body["url"] as? String,
                  let url = URL(string: raw),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https" else { return }
            NSWorkspace.shared.open(url)
            return
        }
        if message.name == "revealFile" {
            guard let body = message.body as? [String: Any],
                  let raw = body["path"] as? String, !raw.isEmpty else { return }
            let fm = FileManager.default
            if fm.fileExists(atPath: raw) {
                // Open the containing folder in Finder and select the file
                NSWorkspace.shared.selectFile(raw, inFileViewerRootedAtPath: "")
            } else {
                let dir = (raw as NSString).deletingLastPathComponent
                if fm.fileExists(atPath: dir) {
                    NSWorkspace.shared.open(URL(fileURLWithPath: dir))
                }
            }
            return
        }
        if message.name == "installAndQuit" {
            guard let body = message.body as? [String: Any],
                  let raw = body["path"] as? String,
                  !raw.isEmpty else { return }
            let url = URL(fileURLWithPath: raw)
            // Open the downloaded installer (mount the dmg / expand the zip), then quit the old version;
            // the new version is opened after installation; the data directory stays and the sign-in page returns.
            NSWorkspace.shared.open(url)
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                self?.stopBackend()
                NSApp.terminate(nil)
            }
            return
        }
        guard message.name == "saveFile",
              let body = message.body as? [String: Any],
              let rawName = body["name"] as? String,
              let b64 = body["data"] as? String,
              let data = Data(base64Encoded: b64) else { return }

        let safeName = rawName.replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: ":", with: "_")
        let finalName = safeName.isEmpty ? "certificate.ccert" : safeName

        // ask=true: show the system save panel so the user picks a folder (register/initialise admin certificate saves)
        if (body["ask"] as? Bool) == true {
            let panel = NSSavePanel()
            let ext = (finalName as NSString).pathExtension.lowercased()
            let isCert = ext == "ccert"
            // The same panel also saves update installers, so title/type must follow the filename,
            // never hard-coding certificate text or the .ccert type (or .dmg/.zip saves get renamed or fail).
            panel.title = isCert ? "Save certificate" : "Save file"
            panel.prompt = isCert ? "Save certificate" : "Save"
            panel.message = isCert
                ? "Choose your own folder to save the certificate. This is the only copy; if lost, you must register again."
                : "Choose where to save this file."
            panel.nameFieldStringValue = finalName
            panel.canCreateDirectories = true
            if #available(macOS 11.0, *) {
                if ext == "ccert", let certType = UTType(filenameExtension: "ccert") {
                    panel.allowedContentTypes = [certType]
                } else if !ext.isEmpty, let t = UTType(filenameExtension: ext) {
                    panel.allowedContentTypes = [t]
                }
            }
            panel.beginSheetModal(for: self.window) { resp in
                guard resp == .OK, let url = panel.url else {
                    self.webView.evaluateJavaScript("window.ccCertSaved && ccCertSaved(false)")
                    return
                }
                do {
                    try data.write(to: url, options: .atomic)
                    let raw = (try? JSONSerialization.data(withJSONObject: [url.path])) ?? Data("[]".utf8)
                    let arr = String(data: raw, encoding: .utf8) ?? "[]"
                    self.webView.evaluateJavaScript("window.ccCertSaved && ccCertSaved(true, (\(arr))[0])")
                } catch {
                    self.webView.evaluateJavaScript("window.ccCertSaved && ccCertSaved(false)")
                    let alert = NSAlert()
                    alert.messageText = "Certificate save failed"
                    alert.informativeText = error.localizedDescription
                    alert.runModal()
                }
            }
            return
        }

        let fm = FileManager.default
        let downloads = fm.urls(for: .downloadsDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
        var target = downloads.appendingPathComponent(safeName)
        let base = (safeName as NSString).deletingPathExtension
        let ext = (safeName as NSString).pathExtension
        var seq = 1
        while fm.fileExists(atPath: target.path) {
            let candidate = ext.isEmpty ? "\(base)-\(seq)" : "\(base)-\(seq).\(ext)"
            target = downloads.appendingPathComponent(candidate)
            seq += 1
        }
        do {
            try fm.createDirectory(at: downloads, withIntermediateDirectories: true)
            try data.write(to: target, options: .atomic)
            let raw = (try? JSONSerialization.data(withJSONObject: [target.path])) ?? Data("[]".utf8)
            let arr = String(data: raw, encoding: .utf8) ?? "[]"
            self.webView.evaluateJavaScript("window.ccCertSaved && ccCertSaved(true, (\(arr))[0])")
        } catch {
            let alert = NSAlert()
            alert.messageText = "File save failed"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            self.webView.evaluateJavaScript("window.ccCertSaved && ccCertSaved(false)")
        }
    }

    // MARK: - JS -> native new-message notification

    // No interruption in the foreground (the page already toasts); a system notification when in the background.
    func postSystemNotification(title: String, text: String) {
        guard !NSApp.isActive || !(window?.isKeyWindow ?? false) else { return }
        guard !text.isEmpty else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound, .provisional]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = title.isEmpty ? "ChainChat" : title
            content.body = text
            content.sound = .default
            let req = UNNotificationRequest(
                identifier: "cc-msg-\(Int(Date().timeIntervalSince1970 * 1000))",
                content: content, trigger: nil)
            center.add(req)
        }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
        completionHandler()
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }

    // MARK: - Navigation failure fallback

    // MARK: - WKUIDelegate: JS alert / confirm / prompt
    // WKWebView shows no confirm panel by default: without runJavaScriptConfirmPanel, confirm() simply
    // returns false and buttons look dead. Add the native dialog so the real result reaches JS.
    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
        completionHandler()
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.alertStyle = .warning
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        completionHandler(alert.runModal() == .alertFirstButtonReturn)
    }

    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String,
                 defaultText: String?, initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping (String?) -> Void) {
        let alert = NSAlert()
        alert.messageText = prompt
        let input = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        input.stringValue = defaultText ?? ""
        alert.accessoryView = input
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        let accepted = alert.runModal() == .alertFirstButtonReturn
        completionHandler(accepted ? input.stringValue : nil)
    }

    // MARK: - WKUIDelegate: file selection
    // Never hard-code the types: certificate import is .ccert, installer upload is .apk/.exe/.dmg/.zip.
    // The old implementation fixed certificate formats, greying out every installer in the panel.
    // Filtering now follows the triggering <input type=file>'s accept; unspecified or unknown
    // suffixes (.exe/.apk have no registered UTType on macOS) fall back to all files so selection works.
    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping ([URL]?) -> Void) {
        let js = """
        (function(){
          if (typeof window.__ccFileAccept === 'string') return window.__ccFileAccept;
          var el = document.activeElement;
          if (el && el.tagName === 'INPUT' && el.type === 'file') return el.getAttribute('accept') || '';
          return '';
        })()
        """
        webView.evaluateJavaScript(js) { [weak self] result, _ in
            guard let self = self else { return }
            let accept = (result as? String) ?? ""
            DispatchQueue.main.async {
                self.presentOpenPanel(accept: accept, parameters: parameters,
                                      completionHandler: completionHandler)
            }
        }
    }

    /// Record the accept of the most recently clicked file input for panel filtering.
    private static let fileAcceptHook = """
    (function(){
      if (window.__ccFileAcceptHook) return;
      window.__ccFileAcceptHook = 1;
      document.addEventListener('click', function(e){
        var t = e.target, i = 0;
        while (t && i < 4) {
          if (t.tagName === 'INPUT' && t.type === 'file') {
            window.__ccFileAccept = t.getAttribute('accept') || '';
            return;
          }
          if (t.tagName === 'LABEL') {
            var inp = t.querySelector('input[type=file]');
            if (inp) { window.__ccFileAccept = inp.getAttribute('accept') || ''; return; }
          }
          t = t.parentElement; i++;
        }
      }, true);
    })();
    """

    private func presentOpenPanel(accept: String, parameters: WKOpenPanelParameters,
                                  completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.prompt = "Choose file"
        let exts = Self.acceptExtensions(accept)
        if !exts.isEmpty {
            // .ccert / .ccbak are this app's private suffixes without a registered UTType, so
            // UTType(filenameExtension:) returns nil. Previously unrecognised suffixes gave up filtering entirely,
            // listing the whole directory. Fall back to extension filtering; only when every suffix
            // is a known system type is allowedContentTypes used.
            let known = exts.compactMap { UTType(filenameExtension: $0) }
            if #available(macOS 11.0, *), known.count == exts.count, !known.isEmpty {
                panel.allowedContentTypes = known
            } else {
                panel.allowedFileTypes = exts
            }
            panel.message = "Allowed: " + exts.map { "." + $0 }.joined(separator: ", ")
        } else {
            panel.message = "Choose a file"
        }
        panel.beginSheetModal(for: self.window) { resp in
            completionHandler(resp == .OK ? panel.urls : nil)
        }
    }

    /// Parse accept: `.ccert,.apk,.exe,.dmg,.zip` -> ["ccert","apk",...];
    /// MIME types or wildcards yield an empty array (no restriction).
    private static func acceptExtensions(_ accept: String) -> [String] {
        let raw = accept.trimmingCharacters(in: .whitespaces)
        if raw.isEmpty || raw.contains("*") || raw.contains("/") { return [] }
        var out: [String] = []
        for item in raw.split(separator: ",") {
            let s = item.trimmingCharacters(in: .whitespaces).lowercased()
            guard s.hasPrefix("."), s.count > 1 else { continue }
            out.append(String(s.dropFirst()))
        }
        return out
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        // Reset the navigation retry count after the main frame loads.
        navRetryCount = 0
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        handleNavigationFailure(error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        handleNavigationFailure(error)
    }

    // When the WKWebView content process is reclaimed/crashes, the old DOM stays on screen and
    // every fetch then reports a bare "Load failed"; reload the local UI.
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        navRetryCount = 0
        if let port = portValue, port > 0 {
            hasLoadedUI = false
            loadUI(port: port)
        } else {
            showSplash()
        }
    }

    private func handleNavigationFailure(_ error: Error) {
        // A just-ready backend or a transient local HTTP refusal fails the main frame; retry twice
        // so users do not think sign-in broke. Show the error page only after repeated failures.
        let ns = error as NSError
        let transient = ns.domain == NSURLErrorDomain
            && [NSURLErrorCannotConnectToHost,
               NSURLErrorNetworkConnectionLost, NSURLErrorNotConnectedToInternet,
               NSURLErrorTimedOut].contains(ns.code)
        if transient && navRetryCount < 2, let port = portValue, port > 0 {
            navRetryCount += 1
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
                guard let self = self, !self.stopping else { return }
                self.hasLoadedUI = false
                self.loadUI(port: port)
            }
            return
        }
        if hasLoadedUI { showError("UI failed to load: \(error.localizedDescription)") }
    }

    // MARK: - Menus

    func buildMenu() {
        let mainMenu = NSMenu()

        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About ChainChat", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "Hide ChainChat", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "Quit ChainChat", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem()
        mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu

        let viewItem = NSMenuItem()
        mainMenu.addItem(viewItem)
        let viewMenu = NSMenu(title: "View")
        let reload = NSMenuItem(title: "Reload UI", action: #selector(reloadUI), keyEquivalent: "r")
        reload.target = self
        viewMenu.addItem(reload)
        let full = NSMenuItem(title: "Enter Full Screen", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
        full.keyEquivalentModifierMask = [.command, .control]
        viewMenu.addItem(full)
        viewItem.submenu = viewMenu

        let helpItem = NSMenuItem()
        mainMenu.addItem(helpItem)
        let helpMenu = NSMenu(title: "Help")
        let phone = NSMenuItem(title: "Phone / tablet access…", action: #selector(showPhonePanel), keyEquivalent: "")
        phone.target = self
        helpMenu.addItem(phone)
        helpItem.submenu = helpMenu

        let winItem = NSMenuItem()
        mainMenu.addItem(winItem)
        let winMenu = NSMenu(title: "Window")
        winMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "Close Window", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = winMenu

        NSApp.mainMenu = mainMenu
    }

    // MARK: - Phone / tablet access

    func qrImage(_ text: String, dimension: CGFloat) -> NSImage? {
        guard let data = text.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        let rep = NSCIImageRep(ciImage: scaled)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }

    @objc func showPhonePanel() {
        if let w = phonePanel, w.isVisible {
            w.makeKeyAndOrderFront(nil)
            return
        }
        let urlText: String
        if let lan = lanURL {
            urlText = lan
        } else if let port = portValue {
            urlText = "http://<this Mac LAN IP>:\(port)/"
        } else {
            urlText = "The node is still starting; try again shortly"
        }

        let panel = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 520),
                             styleMask: [.titled, .closable],
                             backing: .buffered, defer: false)
        panel.title = "Phone / tablet access"
        panel.backgroundColor = NSColor(calibratedRed: 0.027, green: 0.039, blue: 0.063, alpha: 1)
        panel.isReleasedWhenClosed = false
        panel.center()

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 14
        stack.edgeInsets = NSEdgeInsets(top: 22, left: 24, bottom: 22, right: 24)

        let title = NSTextField(labelWithString: "Scan with your phone to open ChainChat")
        title.font = .systemFont(ofSize: 15, weight: .semibold)
        title.textColor = .white
        stack.addArrangedSubview(title)

        let qrView = NSImageView()
        qrView.imageScaling = .scaleProportionallyUpOrDown
        qrView.image = qrImage(urlText, dimension: 260)
        qrView.translatesAutoresizingMaskIntoConstraints = false
        qrView.widthAnchor.constraint(equalToConstant: 260).isActive = true
        qrView.heightAnchor.constraint(equalToConstant: 260).isActive = true
        if qrView.image == nil {
            qrView.image = NSImage(named: NSImage.cautionName)
        }
        stack.addArrangedSubview(qrView)

        let urlLabel = NSTextField(labelWithString: urlText)
        urlLabel.font = .monospacedSystemFont(ofSize: 12.5, weight: .regular)
        urlLabel.textColor = NSColor(calibratedRed: 0.22, green: 0.88, blue: 0.78, alpha: 1)
        urlLabel.isSelectable = true
        stack.addArrangedSubview(urlLabel)

        let hint = NSTextField(wrappingLabelWithString:
            "Keep the phone and this Mac on the same Wi-Fi / LAN; no address needs typing.\nIf it cannot connect at first, allow ChainChat in System Settings > Network > Firewall.\nIn Safari, use Share > Add to Home Screen for an app-like full-screen view.")
        hint.font = .systemFont(ofSize: 11.5)
        hint.textColor = NSColor(calibratedWhite: 0.68, alpha: 1)
        hint.alignment = .center
        hint.preferredMaxLayoutWidth = 320
        stack.addArrangedSubview(hint)

        let copyBtn = NSButton(title: "Copy link", target: self, action: #selector(copyPhoneURL))
        copyBtn.bezelStyle = .rounded
        stack.addArrangedSubview(copyBtn)

        let content = NSView()
        content.addSubview(stack)
        stack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: content.topAnchor),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
        ])
        panel.contentView = content
        panel.makeKeyAndOrderFront(nil)
        phonePanel = panel
    }

    @objc func copyPhoneURL() {
        var text = lanURL ?? ""
        if text.isEmpty, let port = portValue { text = "http://127.0.0.1:\(port)/" }
        guard !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    @objc func reloadUI() {
        if let port = portValue {
            let suffix = UserDefaults.standard.bool(forKey: "onboarded") ? "/?onboarded=1" : "/"
            webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(port)\(suffix)")!))
        } else {
            showSplash()
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
