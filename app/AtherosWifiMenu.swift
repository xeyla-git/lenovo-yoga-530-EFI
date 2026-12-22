// AtherosWifi menu-bar app: scan, join (passwords kept in the macOS Keychain), disconnect, forget,
// and auto-join a remembered network at login, on wake and when the link has been lost.
// Talks to the AtherosWifi kext through its user client (selector 0, text protocol), like atherosctl.
// The password never reaches the driver: the WPA2 key (PMK) is derived here with PBKDF2-SHA1.
import Cocoa
import IOKit
import CommonCrypto
import Security

// MARK: - Driver

struct Network {
    let ssid: String
    let rssi: Int
    let security: String      // "WPA2", "open", "WEP/WPA"
    let bands: String         // "2.4 GHz", "5 GHz", "2.4+5 GHz"
    var joinable: Bool { security == "WPA2" }
}

enum Driver {
    static var loaded: Bool {
        let svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AtherosWifi"))
        if svc != 0 { IOObjectRelease(svc) }
        return svc != 0
    }

    /// One command; nil when the driver is missing or the call fails.
    static func call(_ cmd: [UInt8]) -> String? {
        let svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AtherosWifi"))
        guard svc != 0 else { return nil }
        defer { IOObjectRelease(svc) }
        var conn: io_connect_t = 0
        guard IOServiceOpen(svc, mach_task_self_, 0, &conn) == KERN_SUCCESS else { return nil }
        defer { IOServiceClose(conn) }
        var input = cmd
        var out = [UInt8](repeating: 0, count: 4096)
        var outLen = out.count - 1
        let kr = input.withUnsafeMutableBytes { ib in
            out.withUnsafeMutableBytes { ob in
                IOConnectCallStructMethod(conn, 0, ib.baseAddress, ib.count, ob.baseAddress, &outLen)
            }
        }
        for i in input.indices { input[i] = 0 }
        guard kr == KERN_SUCCESS else { return nil }
        return String(decoding: out[0..<outLen], as: UTF8.self)
    }

    static func call(_ cmd: String) -> String? { call(Array(cmd.utf8)) }

    /// Connected network name, or nil.
    static func connectedSSID(from status: String) -> String? {
        guard let first = status.split(separator: "\n").first, first.hasPrefix("connected to ") else { return nil }
        let rest = first.dropFirst("connected to ".count)
        guard let r = rest.range(of: " (channel", options: .backwards) else { return String(rest) }
        return String(rest[..<r.lowerBound])
    }

    /// The driver prints "%-32s %4d dBm  %-7s <bands>" per network name.
    static func parseScan(_ text: String) -> [Network] {
        var list: [Network] = []
        for line in text.split(separator: "\n") {
            let chars = Array(line)
            guard chars.count > 33 else { continue }
            var name = String(chars[0..<32])
            while name.hasSuffix(" ") { name.removeLast() }
            let parts = String(chars[33...]).split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard parts.count >= 4, let rssi = Int(parts[0]), parts[1] == "dBm", !name.isEmpty else { continue }
            list.append(Network(ssid: name, rssi: rssi, security: parts[2], bands: parts[3...].joined(separator: " ")))
        }
        return list
    }

    static func scan() -> [Network]? {
        guard let t = call("scan") else { return nil }
        return parseScan(t)
    }

    /// Returns nil on success, otherwise the driver's error text.
    static func connect(ssid: String, password: String) -> String? {
        let ssidBytes = Array(ssid.utf8)
        var pw = Array(password.utf8)
        guard (1...32).contains(ssidBytes.count) else { return "bad network name" }
        guard (8...63).contains(pw.count) else { return "WPA2 passwords are 8 to 63 characters" }
        var pmk = [UInt8](repeating: 0, count: 32)
        let r = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, pw.count, ssidBytes, ssidBytes.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 4096, &pmk, 32)
        for i in pw.indices { pw[i] = 0 }
        guard r == kCCSuccess else { return "key derivation failed" }
        var sn = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &sn)
        var cmd = Array("connect\n".utf8) + ssidBytes + [0x0a]
        let hex = Array("0123456789abcdef".utf8)
        for b in pmk { cmd.append(hex[Int(b >> 4)]); cmd.append(hex[Int(b & 15)]) }
        cmd.append(0x0a)
        for b in sn { cmd.append(hex[Int(b >> 4)]); cmd.append(hex[Int(b & 15)]) }
        for i in pmk.indices { pmk[i] = 0 }
        let out = call(cmd)
        for i in cmd.indices { cmd[i] = 0 }
        guard let o = out else { return "the driver did not answer" }
        if o.hasPrefix("connected") { return nil }
        var msg = o.trimmingCharacters(in: .whitespacesAndNewlines)
        if msg.hasPrefix("error: ") { msg.removeFirst(7) }
        return msg
    }
}

// MARK: - Keychain and known networks

enum Keychain {
    static let service = "AtherosWifi"

    static func save(_ ssid: String, _ password: String) {
        delete(ssid)
        let q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                                  kSecAttrAccount: ssid, kSecAttrLabel: "AtherosWifi: \(ssid)",
                                  kSecValueData: Data(password.utf8)]
        SecItemAdd(q as CFDictionary, nil)
    }

    static func load(_ ssid: String) -> String? {
        let q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                                  kSecAttrAccount: ssid, kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let d = item as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func delete(_ ssid: String) {
        let q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: ssid]
        SecItemDelete(q as CFDictionary)
    }
}

enum Known {
    static let key = "knownNetworks"                       // most recently joined first
    static var list: [String] { UserDefaults.standard.stringArray(forKey: key) ?? [] }
    static func add(_ ssid: String) {
        var l = list.filter { $0 != ssid }
        l.insert(ssid, at: 0)
        UserDefaults.standard.set(l, forKey: key)
    }
    static func remove(_ ssid: String) {
        UserDefaults.standard.set(list.filter { $0 != ssid }, forKey: key)
        Keychain.delete(ssid)
    }
}

/// Join the most recently used remembered network that is in range. Runs on the driver queue.
func autoJoinNow() -> String {
    if let s = Driver.call("status"), let c = Driver.connectedSSID(from: s) { return "already connected to \(c)" }
    let known = Known.list
    if known.isEmpty { return "no remembered networks" }
    guard let nets = Driver.scan() else { return "driver not available" }
    let visible = Set(nets.filter { $0.joinable }.map { $0.ssid })
    for ssid in known where visible.contains(ssid) {
        guard let pw = Keychain.load(ssid) else { continue }
        if let err = Driver.connect(ssid: ssid, password: pw) { return "could not join \(ssid): \(err)" }
        return "joined \(ssid)"
    }
    return "no remembered network in range"
}

// MARK: - Login item (LaunchAgent)

enum LoginItem {
    static let label = "local.atheroswifi.menu"
    static var url: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/\(label).plist")
    }
    static var enabled: Bool { FileManager.default.fileExists(atPath: url.path) }
    static func set(_ on: Bool) {
        if on {
            let plist: [String: Any] = ["Label": label, "ProgramArguments": [Bundle.main.executablePath ?? ""],
                                        "RunAtLoad": true, "ProcessType": "Interactive"]
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            (plist as NSDictionary).write(to: url, atomically: true)
        } else {
            try? FileManager.default.removeItem(at: url)
        }
    }
}

// MARK: - Menu bar

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let queue = DispatchQueue(label: "atheroswifi.driver")
    var item: NSStatusItem!
    var networks: [Network] = []
    var connected: String?
    var driverLoaded = true
    var busy: String?
    var userDisconnected = false
    var lastScanWhileConnected = false
    var timer: Timer?

    func applicationDidFinishLaunching(_ n: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        updateIcon()
        refresh { self.autoJoin() }
        timer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
            self?.refresh { self?.autoJoin() }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil,
                                                          queue: .main) { [weak self] _ in
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { self?.refresh { self?.autoJoin() } }
        }
    }

    // State from the driver (status + cached scan list), then UI.
    func refresh(then: (() -> Void)? = nil) {
        queue.async {
            let loaded = Driver.loaded
            let status = loaded ? Driver.call("status") : nil
            let c = status.flatMap { Driver.connectedSSID(from: $0) }
            // While connected the driver answers "scan" instantly with its last results.
            let cached = c != nil ? Driver.scan() : nil
            DispatchQueue.main.async {
                self.driverLoaded = loaded && status != nil
                self.connected = c
                if let n = cached, !n.isEmpty, self.networks.isEmpty { self.networks = n; self.lastScanWhileConnected = true }
                self.updateIcon()
                then?()
            }
        }
    }

    func autoJoin() {
        guard driverLoaded, connected == nil, busy == nil, !userDisconnected, !Known.list.isEmpty else { return }
        busy = "Joining a remembered network…"
        updateIcon()
        queue.async {
            let result = autoJoinNow()
            NSLog("AtherosWifi auto-join: %@", result)
            DispatchQueue.main.async {
                self.busy = nil
                if result.hasPrefix("joined") { self.connected = String(result.dropFirst("joined ".count)) }
                self.refresh()
            }
        }
    }

    func updateIcon() {
        let name: String
        if !driverLoaded { name = "wifi.exclamationmark" }
        else if busy != nil { name = "wifi.circle" }
        else if connected != nil { name = "wifi" }
        else { name = "wifi.slash" }
        let img = NSImage(systemSymbolName: name, accessibilityDescription: "Wi-Fi")
        img?.isTemplate = true
        item.button?.image = img
        item.button?.toolTip = connected.map { "Wi-Fi: \($0)" } ?? "Wi-Fi: not connected"
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let title: String
        if !driverLoaded { title = "Wi-Fi driver not loaded" }
        else if let b = busy { title = b }
        else if let c = connected { title = "Connected to \(c)" }
        else { title = "Wi-Fi: not connected" }
        let head = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        head.isEnabled = false
        menu.addItem(head)
        guard driverLoaded else { addFooter(menu); return }

        if connected != nil {
            menu.addItem(withTitle: "Disconnect", action: #selector(disconnect), keyEquivalent: "").target = self
        }
        menu.addItem(.separator())
        let scanItem = menu.addItem(withTitle: busy == "Scanning…" ? "Scanning…" : "Scan for Networks",
                                    action: busy == nil ? #selector(scan) : nil, keyEquivalent: "")
        scanItem.target = self
        if networks.isEmpty {
            let none = NSMenuItem(title: "No scan results yet", action: nil, keyEquivalent: "")
            none.isEnabled = false
            menu.addItem(none)
        } else if lastScanWhileConnected {
            let note = NSMenuItem(title: "Last scan (disconnect to scan again)", action: nil, keyEquivalent: "")
            note.isEnabled = false
            menu.addItem(note)
        }
        for n in networks {
            let known = Known.list.contains(n.ssid)
            var t = n.ssid
            if !n.joinable { t += "  (\(n.security), not supported)" }
            let mi = NSMenuItem(title: t, action: n.joinable && busy == nil ? #selector(join(_:)) : nil, keyEquivalent: "")
            mi.target = self
            mi.representedObject = n.ssid
            mi.state = n.ssid == connected ? .on : .off
            let level = n.rssi >= -55 ? 1.0 : n.rssi >= -67 ? 0.67 : n.rssi >= -75 ? 0.34 : 0.1
            mi.image = NSImage(systemSymbolName: "wifi", variableValue: level, accessibilityDescription: nil)
            mi.toolTip = "\(n.rssi) dBm, \(n.security), \(n.bands)\(known ? ", remembered" : "")"
            menu.addItem(mi)
        }
        menu.addItem(.separator())
        let knownMenu = NSMenu()
        for ssid in Known.list {
            let f = NSMenuItem(title: "Forget \(ssid)", action: #selector(forget(_:)), keyEquivalent: "")
            f.target = self
            f.representedObject = ssid
            knownMenu.addItem(f)
        }
        if Known.list.isEmpty {
            let none = NSMenuItem(title: "None", action: nil, keyEquivalent: "")
            none.isEnabled = false
            knownMenu.addItem(none)
        }
        let km = NSMenuItem(title: "Remembered Networks", action: nil, keyEquivalent: "")
        km.submenu = knownMenu
        menu.addItem(km)
        addFooter(menu)
    }

    func addFooter(_ menu: NSMenu) {
        let login = menu.addItem(withTitle: "Open at Login", action: #selector(toggleLogin), keyEquivalent: "")
        login.target = self
        login.state = LoginItem.enabled ? .on : .off
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit AtherosWifi", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    }

    @objc func scan() {
        busy = "Scanning…"
        updateIcon()
        let wasConnected = connected != nil
        queue.async {
            let nets = Driver.scan()
            DispatchQueue.main.async {
                self.busy = nil
                if let n = nets { self.networks = n; self.lastScanWhileConnected = wasConnected }
                self.refresh()
            }
        }
    }

    @objc func join(_ sender: NSMenuItem) {
        guard let ssid = sender.representedObject as? String else { return }
        if let pw = Keychain.load(ssid) { doConnect(ssid, pw, remember: true, fromKeychain: true) }
        else { askPassword(ssid) }
    }

    func askPassword(_ ssid: String, message: String? = nil) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "The Wi-Fi network \u{201C}\(ssid)\u{201D} requires a WPA2 password."
        alert.informativeText = message ?? ""
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 260, height: 52))
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 28, width: 260, height: 24))
        field.placeholderString = "Password"
        let remember = NSButton(checkboxWithTitle: "Remember this network", target: nil, action: nil)
        remember.frame = NSRect(x: 0, y: 0, width: 260, height: 20)
        remember.state = .on
        box.addSubview(field)
        box.addSubview(remember)
        alert.accessoryView = box
        alert.addButton(withTitle: "Join")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        doConnect(ssid, field.stringValue, remember: remember.state == .on, fromKeychain: false)
        field.stringValue = ""
    }

    func doConnect(_ ssid: String, _ pw: String, remember: Bool, fromKeychain: Bool) {
        busy = "Connecting to \(ssid)…"
        userDisconnected = false
        updateIcon()
        queue.async {
            let err = Driver.connect(ssid: ssid, password: pw)
            DispatchQueue.main.async {
                self.busy = nil
                if err == nil {
                    self.connected = ssid
                    if remember { if !fromKeychain { Keychain.save(ssid, pw) }; Known.add(ssid) }
                } else {
                    let wrong = err!.contains("password")
                    if wrong { self.askPassword(ssid, message: "Could not join: \(err!). Check the password and try again.") }
                    else {
                        NSApp.activate(ignoringOtherApps: true)
                        let a = NSAlert()
                        a.messageText = "Could not join \u{201C}\(ssid)\u{201D}"
                        a.informativeText = err!
                        a.runModal()
                    }
                }
                self.refresh()
            }
        }
    }

    @objc func disconnect() {
        userDisconnected = true                            // no auto-join until the user joins again
        busy = "Disconnecting…"
        updateIcon()
        queue.async {
            _ = Driver.call("disconnect")
            DispatchQueue.main.async { self.busy = nil; self.connected = nil; self.refresh() }
        }
    }

    @objc func forget(_ sender: NSMenuItem) {
        guard let ssid = sender.representedObject as? String else { return }
        Known.remove(ssid)
    }

    @objc func toggleLogin() { LoginItem.set(!LoginItem.enabled) }
}

// MARK: - Entry point (command-line modes are for testing and setup)

let args = CommandLine.arguments
if args.count >= 2 {
    switch args[1] {
    case "--status":
        print(Driver.call("status") ?? "driver not available")
    case "--scan":
        for n in Driver.scan() ?? [] { print("\(n.ssid) | \(n.rssi) dBm | \(n.security) | \(n.bands)") }
    case "--autojoin":
        print(autoJoinNow())
    case "--remember" where args.count == 3:
        // Password on stdin; stores it in the Keychain and marks the network as known.
        let pw = (readLine(strippingNewline: true) ?? "")
        guard (8...63).contains(pw.utf8.count) else { print("WPA2 passwords are 8 to 63 characters"); exit(1) }
        Keychain.save(args[2], pw)
        Known.add(args[2])
        print(Keychain.load(args[2]) == pw ? "remembered \(args[2])" : "could not store in the Keychain")
    case "--login-item":
        LoginItem.set(true)
        print("login item: \(LoginItem.url.path)")
    default:
        print("usage: AtherosWifiMenu [--status | --scan | --autojoin | --remember <name> | --login-item]")
    }
    exit(0)
}
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
