// GLINT.app — a native macOS shell around the GLINT web files.
//
// The pages are served from inside the app bundle through a private
// glint:// scheme. WebKit treats that scheme as a secure context, so
// WebCrypto works with no local server, no browser and no network.
//
// Security keys: macOS only lets an app's web view reach a security key if
// Apple grants it a browser entitlement. So the page instead asks this app,
// which talks to the key over USB with libfido2 (SecurityKey.swift).

import Cocoa
import WebKit
import UniformTypeIdentifiers

let scheme = "glint"
let webRoot = Bundle.main.resourceURL!.appendingPathComponent("web", isDirectory: true)

/// Serves files from Contents/Resources/web, and nothing outside it.
final class BundleSchemeHandler: NSObject, WKURLSchemeHandler {
    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        guard let url = task.request.url else { return fail(task) }
        var path = url.path
        if path.isEmpty || path == "/" { path = "/index.html" }
        let file = webRoot.appendingPathComponent(String(path.dropFirst())).standardizedFileURL
        // The trailing "/" matters: without it a sibling folder such as
        // "web2" would also pass the check.
        guard file.path.hasPrefix(webRoot.standardizedFileURL.path + "/"),
              let data = try? Data(contentsOf: file) else { return fail(task) }

        let mime = UTType(filenameExtension: file.pathExtension)?.preferredMIMEType
            ?? "application/octet-stream"
        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": mime,
                                                      "Content-Length": String(data.count),
                                                      "Cache-Control": "no-store"])!
        task.didReceive(response)
        task.didReceive(data)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}

    private func fail(_ task: WKURLSchemeTask) {
        task.didFailWithError(NSError(domain: NSURLErrorDomain, code: NSURLErrorFileDoesNotExist))
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate,
                         WKDownloadDelegate, WKScriptMessageHandler, WKScriptMessageHandlerWithReply {
    var window: NSWindow!
    var webView: WKWebView!
    let securityKey = SecurityKey()
    // One key operation at a time: they wait for a touch, and two at once
    // would fight over the device.
    let keyQueue = DispatchQueue(label: "glint.securitykey")
    // Where each download is being written, so it can be quarantined at the end.
    var downloadTargets: [ObjectIdentifier: URL] = [:]

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()

        let config = WKWebViewConfiguration()
        config.setURLSchemeHandler(BundleSchemeHandler(), forURLScheme: scheme)
        config.websiteDataStore = .nonPersistent()   // nothing is kept between launches

        // window.print() does nothing in a bare WKWebView; route it to AppKit.
        let printShim = WKUserScript(
            source: "window.print = function () { window.webkit.messageHandlers.print.postMessage(null); };",
            injectionTime: .atDocumentStart, forMainFrameOnly: true)
        config.userContentController.addUserScript(printShim)

        // Tell the page it is in the native app, where security keys go
        // through window.webkit.messageHandlers.fido instead of WebAuthn.
        config.userContentController.addUserScript(WKUserScript(
            source: "window.GLINT_NATIVE_APP = true;",
            injectionTime: .atDocumentStart, forMainFrameOnly: true))
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "fido")
        config.userContentController.add(self, name: "print")

        securityKey.promptForPIN = { [weak self] title, detail, confirm in
            runPINDialog(title: title, detail: detail, confirm: confirm, window: self?.window)
        }

        webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsBackForwardNavigationGestures = true

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1100, height: 820),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "GLINT"
        window.contentView = webView
        window.setFrameAutosaveName("GLINTMain")
        window.center()
        window.makeKeyAndOrderFront(nil)

        webView.load(URLRequest(url: URL(string: "\(scheme)://app/index.html")!))
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { true }

    // MARK: Menu

    private func buildMenu() {
        let main = NSMenu()

        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About GLINT", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Hide GLINT", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "Quit GLINT", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        // Without an Edit menu, Cmd-C / Cmd-V do nothing in a web view —
        // and pasting recovery shares depends on them.
        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit

        let goItem = NSMenuItem(); main.addItem(goItem)
        let go = NSMenu(title: "Go")
        go.addItem(withTitle: "Lock & Unlock", action: #selector(openMain), keyEquivalent: "1")
        go.addItem(withTitle: "Conceal in a Photo", action: #selector(openConceal), keyEquivalent: "2")
        go.addItem(withTitle: "Self-test", action: #selector(openSelftest), keyEquivalent: "3")
        go.addItem(.separator())
        go.addItem(withTitle: "Back", action: #selector(goBack), keyEquivalent: "[")
        go.addItem(withTitle: "Reload", action: #selector(reload), keyEquivalent: "r")
        goItem.submenu = go

        let windowItem = NSMenuItem(); main.addItem(windowItem)
        let windowMenu = NSMenu(title: "Window")
        windowMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowItem.submenu = windowMenu
        NSApp.windowsMenu = windowMenu

        NSApp.mainMenu = main
    }

    private func open(_ page: String) {
        webView.load(URLRequest(url: URL(string: "\(scheme)://app/\(page)")!))
    }
    @objc func openMain() { open("index.html") }
    @objc func openConceal() { open("conceal.html") }
    @objc func openSelftest() { open("selftest.html") }
    @objc func goBack() { webView.goBack() }
    @objc func reload() { webView.reload() }

    // MARK: Navigation

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if action.shouldPerformDownload { return decisionHandler(.download) }
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        switch url.scheme {
        case scheme, "blob", "data", "about":
            decisionHandler(.allow)
        default:
            // Anything external opens in the user's own browser, never in here.
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        decisionHandler(response.canShowMIMEType ? .allow : .download)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        window.title = webView.title?.isEmpty == false ? webView.title! : "GLINT"
    }

    // MARK: Downloads — saved straight to ~/Downloads, as a browser would.
    // Answering at once matters: the page revokes its blob URL after a second
    // or two, so a slow save dialog could lose the file.

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse,
                  suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let folder = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask)[0]
        let target = uniqueURL(in: folder, for: suggestedFilename)
        downloadTargets[ObjectIdentifier(download)] = target
        completionHandler(target)
    }

    // A decrypted file's name comes from inside the file, so it can be
    // anything — "invoice.command" included. Marking it as downloaded, as a
    // browser does, means Gatekeeper still asks before anything in it runs.
    func downloadDidFinish(_ download: WKDownload) {
        if let target = downloadTargets.removeValue(forKey: ObjectIdentifier(download)) {
            var values = URLResourceValues()
            values.quarantineProperties = [
                kLSQuarantineTypeKey as String: kLSQuarantineTypeOtherDownload,
                kLSQuarantineAgentNameKey as String: "GLINT"
            ]
            var url = target
            do {
                try url.setResourceValues(values)
            } catch {
                alert("The file was saved without its download marker.",
                      "macOS will not warn before opening it. Be careful with \(target.lastPathComponent).")
            }
        }
        NSApp.requestUserAttention(.informationalRequest)
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        downloadTargets.removeValue(forKey: ObjectIdentifier(download))
        alert("The file could not be saved.", error.localizedDescription)
    }

    private func uniqueURL(in folder: URL, for name: String) -> URL {
        let base = (name as NSString).deletingPathExtension
        let ext = (name as NSString).pathExtension
        var candidate = folder.appendingPathComponent(name)
        var n = 1
        while FileManager.default.fileExists(atPath: candidate.path) {
            let numbered = ext.isEmpty ? "\(base) (\(n))" : "\(base) (\(n)).\(ext)"
            candidate = folder.appendingPathComponent(numbered)
            n += 1
        }
        return candidate
    }

    // MARK: File pickers, dialogs, printing

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.canChooseFiles = true
        panel.beginSheetModal(for: window) { result in
            completionHandler(result == .OK ? panel.urls : nil)
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        alert(message, nil)
        completionHandler()
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let a = NSAlert()
        a.messageText = message
        a.addButton(withTitle: "OK")
        a.addButton(withTitle: "Cancel")
        completionHandler(a.runModal() == .alertFirstButtonReturn)
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "print" else { return }
        let info = NSPrintInfo.shared
        info.isVerticallyCentered = false
        let op = webView.printOperation(with: info)
        op.view?.frame = webView.bounds
        op.runModal(for: window, delegate: nil, didRun: nil, contextInfo: nil)
    }

    // MARK: Security key bridge

    // Requests from webauthn.js. Bytes travel as base64url; replies are
    // {ok, ...} objects so the page can keep error names (AbortError).
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        guard message.frameInfo.isMainFrame,
              message.frameInfo.securityOrigin.protocol == scheme,
              let body = message.body as? [String: Any],
              let op = body["op"] as? String else {
            return replyHandler(["ok": false, "name": "SecurityKeyError", "message": "Bad request."], nil)
        }
        keyQueue.async {
            let reply: [String: Any]
            do {
                switch op {
                case "register":
                    let result = try self.securityKey.register()
                    reply = ["ok": true, "credentialId": base64url(result.credentialId),
                             "prfEnabled": result.prfEnabled]
                case "evaluate":
                    guard let id = fromBase64url(body["credentialId"] as? String ?? ""),
                          let salt = fromBase64url(body["salt"] as? String ?? ""), salt.count >= 32 else {
                        throw SecurityKeyError.message("Bad request.")
                    }
                    let uv = body["userVerification"] as? String ?? "required"
                    let secret = try self.securityKey.evaluate(credentialId: id, salt: salt, userVerification: uv)
                    reply = ["ok": true, "secret": base64url(secret)]
                default:
                    throw SecurityKeyError.message("Unknown request.")
                }
            } catch let e as SecurityKeyError {
                reply = ["ok": false, "name": e.name, "message": e.text]
            } catch {
                reply = ["ok": false, "name": "SecurityKeyError", "message": error.localizedDescription]
            }
            DispatchQueue.main.async { replyHandler(reply, nil) }
        }
    }

    private func alert(_ title: String, _ detail: String?) {
        let a = NSAlert()
        a.messageText = title
        if let detail = detail { a.informativeText = detail }
        a.runModal()
    }
}

func base64url(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func fromBase64url(_ text: String) -> Data? {
    var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while s.count % 4 != 0 { s += "=" }
    return Data(base64Encoded: s)
}

@main
enum GLINTApp {
    static let delegate = AppDelegate()
    static func main() {
        let app = NSApplication.shared
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        app.run()
    }
}
