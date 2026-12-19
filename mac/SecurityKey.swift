// SecurityKey.swift — talks to a FIDO2 security key directly over USB, using
// Yubico's libfido2, so the Mac app can use the same key as the browser.
//
// The web view cannot reach security keys (macOS keeps that for apps with a
// browser entitlement), but a key is just a USB device speaking CTAP2, which
// any app may talk to. The page asks for the key's PRF output; this file
// produces EXACTLY what the browser would:
//
//   * WebAuthn's PRF extension does not pass the caller's salt to the key. It
//     sends SHA-256("WebAuthn PRF" || 0x00 || salt) to CTAP2's hmac-secret.
//     We apply the same transform.
//   * The relying party is "localhost" — the origin the browser version runs
//     on — so a key enrolled in either place works in both, and files sealed
//     in the browser open here.
//   * hmac-secret returns a different secret with and without user
//     verification. Supplying the PIN is user verification, as in a browser,
//     so 'required' / 'preferred' / 'discouraged' map onto when we send it.

import Foundation
import CryptoKit
import AppKit

enum SecurityKeyError: Error {
    case cancelled
    case message(String)

    var name: String {
        if case .cancelled = self { return "AbortError" }
        return "SecurityKeyError"
    }
    var text: String {
        switch self {
        case .cancelled: return "Cancelled."
        case .message(let m): return m
        }
    }
}

final class SecurityKey {
    static let relyingParty = "localhost"

    /// Asks the user for a PIN on the main thread. Returns nil if cancelled.
    var promptForPIN: (_ title: String, _ detail: String, _ confirm: Bool) -> String? = { _, _, _ in nil }

    init() { fido_init(0) }

    // MARK: Operations (call off the main thread: they wait for a touch)

    /// Enrols a new credential with hmac-secret. Sets a PIN first if the key
    /// has none, because every new GLINT file requires one.
    func register() throws -> (credentialId: Data, prfEnabled: Bool) {
        let dev = try openFirstKey()
        defer { close(dev) }
        guard supportsHmacSecret(dev) else {
            throw SecurityKeyError.message(
                "This security key does not support hmac-secret, so it cannot derive " +
                "encryption keys (YubiKey 5 series and later can).")
        }

        var pin: String
        if fido_dev_has_pin(dev) {
            pin = try askPIN("Enter your security key's PIN",
                             "GLINT asks for it every time it uses the key.")
        } else {
            guard let newPIN = promptOnMain("Set a PIN for your security key",
                    "GLINT requires one. Use at least 4 characters; you will need it to open your files.",
                    true) else { throw SecurityKeyError.cancelled }
            try check(fido_dev_set_pin(dev, newPIN, nil), during: "setting the PIN")
            pin = newPIN
        }
        defer { pin = "" }

        guard let cred = fido_cred_new() else { throw SecurityKeyError.message("Out of memory.") }
        var credPtr: OpaquePointer? = cred
        defer { fido_cred_free(&credPtr) }

        let clientDataHash = randomBytes(32)
        let userId = randomBytes(16)
        try check(fido_cred_set_type(cred, COSE_ES256), during: "preparing")
        try clientDataHash.withUnsafeBytes { p in
            try check(fido_cred_set_clientdata_hash(cred, p.bindMemory(to: UInt8.self).baseAddress, 32), during: "preparing")
        }
        try check(fido_cred_set_rp(cred, SecurityKey.relyingParty, "GLINT"), during: "preparing")
        try userId.withUnsafeBytes { p in
            try check(fido_cred_set_user(cred, p.bindMemory(to: UInt8.self).baseAddress, 16,
                                         "glint", "GLINT key", nil), during: "preparing")
        }
        try check(fido_cred_set_extensions(cred, FIDO_EXT_HMAC_SECRET), during: "preparing")
        try check(fido_cred_set_rk(cred, FIDO_OPT_TRUE), during: "preparing")

        try check(fido_dev_make_cred(dev, cred, pin), during: "enrolling")

        guard let idPtr = fido_cred_id_ptr(cred) else {
            throw SecurityKeyError.message("The key did not return a credential.")
        }
        let id = Data(bytes: idPtr, count: fido_cred_id_len(cred))
        // Support was confirmed up front; the first evaluate() proves it.
        return (id, true)
    }

    /// The key's PRF output for `salt`, exactly as WebAuthn's PRF extension
    /// would return it for the same credential and user-verification state.
    func evaluate(credentialId: Data, salt: Data, userVerification: String) throws -> Data {
        guard !credentialId.isEmpty else {
            throw SecurityKeyError.message("This file does not record which security key it needs.")
        }
        // With several keys plugged in (a primary and a backup, say), use the
        // one that holds this credential rather than whichever is listed
        // first. A browser asks every key at once; we ask each silently.
        let devices = try openAllKeys()
        defer { devices.forEach(close) }
        let dev = devices.count == 1 ? devices[0]
            : (devices.first { holdsCredential($0, credentialId) } ?? devices[0])

        var pin: String? = nil
        switch userVerification {
        case "required":
            guard fido_dev_has_pin(dev) else {
                throw SecurityKeyError.message(
                    "This file needs your key's PIN, but this key has no PIN set. " +
                    "Is it the right key?")
            }
            pin = try askPIN("Enter your security key's PIN", "Needed to open this file.")
        case "preferred":
            // What a browser does under 'preferred': verify if the key can.
            if fido_dev_has_pin(dev) {
                pin = try askPIN("Enter your security key's PIN", "Needed to open this file.")
            }
        default:
            break   // 'discouraged': no PIN, so the key uses its no-PIN secret
        }
        defer { pin = nil }

        guard let assert = fido_assert_new() else { throw SecurityKeyError.message("Out of memory.") }
        var assertPtr: OpaquePointer? = assert
        defer { fido_assert_free(&assertPtr) }

        let prfSalt = webAuthnPRFSalt(salt)
        let clientDataHash = randomBytes(32)
        try check(fido_assert_set_rp(assert, SecurityKey.relyingParty), during: "preparing")
        try clientDataHash.withUnsafeBytes { p in
            try check(fido_assert_set_clientdata_hash(assert, p.bindMemory(to: UInt8.self).baseAddress, 32), during: "preparing")
        }
        try credentialId.withUnsafeBytes { p in
            try check(fido_assert_allow_cred(assert, p.bindMemory(to: UInt8.self).baseAddress, credentialId.count), during: "preparing")
        }
        try check(fido_assert_set_extensions(assert, FIDO_EXT_HMAC_SECRET), during: "preparing")
        try prfSalt.withUnsafeBytes { p in
            try check(fido_assert_set_hmac_salt(assert, p.bindMemory(to: UInt8.self).baseAddress, 32), during: "preparing")
        }

        try check(fido_dev_get_assert(dev, assert, pin), during: "reading the key")

        guard fido_assert_count(assert) >= 1,
              fido_assert_hmac_secret_len(assert, 0) >= 32,
              let secretPtr = fido_assert_hmac_secret_ptr(assert, 0) else {
            throw SecurityKeyError.message(
                "This security key does not support hmac-secret, so it cannot derive " +
                "encryption keys (YubiKey 5 series and later can).")
        }
        return Data(bytes: secretPtr, count: 32)
    }

    // MARK: Helpers

    private func supportsHmacSecret(_ dev: OpaquePointer) -> Bool {
        guard let info = fido_cbor_info_new() else { return false }
        var infoPtr: OpaquePointer? = info
        defer { fido_cbor_info_free(&infoPtr) }
        guard fido_dev_get_cbor_info(dev, info) == FIDO_OK,
              let names = fido_cbor_info_extensions_ptr(info) else { return false }
        for i in 0..<fido_cbor_info_extensions_len(info) {
            if let name = names[i], String(cString: name) == "hmac-secret" { return true }
        }
        return false
    }

    /// SHA-256("WebAuthn PRF" || 0x00 || salt) — WebAuthn Level 3, §10.1.4.
    func webAuthnPRFSalt(_ salt: Data) -> Data {
        var input = Data("WebAuthn PRF".utf8)
        input.append(0)
        input.append(salt)
        return Data(SHA256.hash(data: input))
    }

    /// Asks a key, without a touch or PIN, whether it holds `credentialId`
    /// for our relying party. CTAP2 allows this silent check (up = false).
    private func holdsCredential(_ dev: OpaquePointer, _ credentialId: Data) -> Bool {
        guard let probe = fido_assert_new() else { return false }
        var probePtr: OpaquePointer? = probe
        defer { fido_assert_free(&probePtr) }
        let hash = randomBytes(32)
        let ready = fido_assert_set_rp(probe, SecurityKey.relyingParty) == FIDO_OK
            && hash.withUnsafeBytes { p in
                fido_assert_set_clientdata_hash(probe, p.bindMemory(to: UInt8.self).baseAddress, 32) } == FIDO_OK
            && credentialId.withUnsafeBytes { p in
                fido_assert_allow_cred(probe, p.bindMemory(to: UInt8.self).baseAddress, credentialId.count) } == FIDO_OK
            && fido_assert_set_up(probe, FIDO_OPT_FALSE) == FIDO_OK
        return ready && fido_dev_get_assert(dev, probe, nil) == FIDO_OK
    }

    private func openFirstKey() throws -> OpaquePointer {
        let devices = try openAllKeys()
        devices.dropFirst().forEach(close)
        return devices[0]
    }

    /// Every connected FIDO2 key, opened. Never empty: throws instead.
    private func openAllKeys() throws -> [OpaquePointer] {
        let max = 16
        guard let list = fido_dev_info_new(max) else { throw SecurityKeyError.message("Out of memory.") }
        var listPtr: OpaquePointer? = list
        defer { fido_dev_info_free(&listPtr, max) }

        var found = 0
        guard fido_dev_info_manifest(list, max, &found) == FIDO_OK, found > 0 else {
            throw SecurityKeyError.message("No security key found. Plug in your key and try again.")
        }
        var opened: [OpaquePointer] = []
        for i in 0..<found {
            guard let info = fido_dev_info_ptr(list, i), let path = fido_dev_info_path(info),
                  let dev = fido_dev_new() else { continue }
            if fido_dev_open(dev, path) == FIDO_OK {
                if fido_dev_is_fido2(dev) { opened.append(dev); continue }
                fido_dev_close(dev)
            }
            var devPtr: OpaquePointer? = dev
            fido_dev_free(&devPtr)
        }
        if !opened.isEmpty { return opened }
        throw SecurityKeyError.message(
            "The connected key does not support FIDO2, so it cannot derive encryption keys.")
    }

    private func close(_ dev: OpaquePointer) {
        fido_dev_close(dev)
        var devPtr: OpaquePointer? = dev
        fido_dev_free(&devPtr)
    }

    private func askPIN(_ title: String, _ detail: String) throws -> String {
        guard let pin = promptOnMain(title, detail, false), !pin.isEmpty else {
            throw SecurityKeyError.cancelled
        }
        return pin
    }

    private func promptOnMain(_ title: String, _ detail: String, _ confirm: Bool) -> String? {
        if Thread.isMainThread { return promptForPIN(title, detail, confirm) }
        return DispatchQueue.main.sync { promptForPIN(title, detail, confirm) }
    }

    private func randomBytes(_ n: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return Data(bytes)
    }

    private func check(_ code: Int32, during step: String) throws {
        guard code != FIDO_OK else { return }
        switch code {
        case FIDO_ERR_PIN_INVALID:
            throw SecurityKeyError.message("Wrong PIN. The key locks after several wrong attempts.")
        case FIDO_ERR_PIN_AUTH_BLOCKED:
            throw SecurityKeyError.message("Too many wrong PINs. Unplug the key, plug it back in, and try again.")
        case FIDO_ERR_PIN_BLOCKED:
            throw SecurityKeyError.message("This key's PIN is blocked. Open the file with two recovery shares instead.")
        case FIDO_ERR_PIN_POLICY_VIOLATION:
            throw SecurityKeyError.message("That PIN is not allowed by the key. Use at least 4 characters.")
        case FIDO_ERR_NO_CREDENTIALS:
            throw SecurityKeyError.message(
                "This is not the security key this file was sealed with. Try another key, " +
                "or open the file with two recovery shares.")
        case FIDO_ERR_ACTION_TIMEOUT, FIDO_ERR_USER_ACTION_TIMEOUT:
            throw SecurityKeyError.message("The key was not touched in time. Try again.")
        case FIDO_ERR_OPERATION_DENIED, FIDO_ERR_KEEPALIVE_CANCEL:
            throw SecurityKeyError.cancelled
        default:
            let reason = String(cString: fido_strerr(code))
            throw SecurityKeyError.message("The security key failed while \(step): \(reason).")
        }
    }
}

/// A modal PIN dialog. With `confirm`, asks twice and insists they match.
func runPINDialog(title: String, detail: String, confirm: Bool, window: NSWindow?) -> String? {
    while true {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = detail
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")

        let first = NSSecureTextField(frame: NSRect(x: 0, y: confirm ? 30 : 0, width: 240, height: 24))
        first.placeholderString = "PIN"
        let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
        second.placeholderString = "Repeat PIN"
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 240, height: confirm ? 54 : 24))
        box.addSubview(first)
        if confirm { box.addSubview(second) }
        alert.accessoryView = box
        alert.window.initialFirstResponder = first

        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        let pin = first.stringValue
        if !confirm { return pin }
        if pin.count < 4 {
            detail_retry(alert: "Use at least 4 characters.")
            continue
        }
        if pin != second.stringValue {
            detail_retry(alert: "The two PINs did not match.")
            continue
        }
        return pin
    }
}

private func detail_retry(alert text: String) {
    let a = NSAlert()
    a.messageText = text
    a.runModal()
}
