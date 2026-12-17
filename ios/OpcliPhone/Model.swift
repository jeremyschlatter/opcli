import Foundation
import LocalAuthentication
import Observation
import Opcli
import UIKit

// MobilePhone is safe to use from any thread (see package mobile).
extension MobilePhone: @retroactive @unchecked Sendable {}

/// A request from the Mac, as package mobile describes it.
struct PendingRequest: Decodable, Identifiable, Equatable {
    struct Scope: Decodable, Equatable {
        var agent: String?
        var title: String
        var started: Date
    }
    var id: String
    var created: Date
    var host: String
    var command: String
    var refs: [String]
    var scope: Scope
    var invoker: String?
    var problem: String?
}

struct SnapshotInfo: Decodable {
    struct Account: Decodable, Identifiable {
        var uuid: String
        var email: String
        var sign_in_url: String
        var vaults: Int
        var items: Int
        var has_key: Bool
        var id: String { uuid }
    }
    var created: Date
    var exporter: String
    var accounts: [Account]?
}

private let decoder: JSONDecoder = {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .custom { dec in
        let s = try dec.singleValueContainer().decode(String.self)
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = f.date(from: s) { return date }
        f.formatOptions = [.withInternetDateTime]
        if let date = f.date(from: s) { return date }
        throw DecodingError.dataCorrupted(.init(codingPath: dec.codingPath, debugDescription: "bad date \(s)"))
    }
    return d
}()

@MainActor @Observable
final class AppModel {
    private(set) var publicKey = ""
    private(set) var paired = false
    private(set) var requests: [PendingRequest] = []
    private(set) var snapshot: SnapshotInfo?
    private(set) var connected = false
    var lastError: String?
    var busy: Set<String> = []

    private var phone: MobilePhone?
    private var pollTask: Task<Void, Never>?

    init() {
        do {
            #if targetEnvironment(simulator)
            try Self.pairFromEnvironment()
            #endif
            var seed = try Keychain.get(Keychain.identity)
            if seed == nil {
                var err: NSError?
                seed = MobileNewIdentity(&err)
                if let err { throw err }
                try Keychain.set(Keychain.identity, seed!)
            }
            var err: NSError?
            publicKey = MobilePublicKey(seed, &err)
            if let pairing = try Keychain.get(Keychain.pairing), let json = String(data: pairing, encoding: .utf8) {
                try open(seed: seed!, pairing: json)
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    #if targetEnvironment(simulator)
    /// For tests in the simulator, which never has real keys: pair as
    /// OPCLI_IDENTITY_SEED (base64) and OPCLI_PAIRING say.
    private static func pairFromEnvironment() throws {
        let env = ProcessInfo.processInfo.environment
        guard let seed = env["OPCLI_IDENTITY_SEED"].flatMap({ Data(base64Encoded: $0) }),
              let pairing = env["OPCLI_PAIRING"] else { return }
        try? FileManager.default.removeItem(atPath: dataDir)
        try Keychain.set(Keychain.identity, seed)
        try Keychain.set(Keychain.pairing, Data(pairing.utf8))
    }
    #endif

    private static var dataDir: String {
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return url.appendingPathComponent("opcli").path
    }

    private func open(seed: Data, pairing: String) throws {
        var err: NSError?
        guard let p = MobileNewPhone(Self.dataDir, seed, pairing, &err) else {
            throw err ?? NSError(domain: "opcli", code: 1)
        }
        phone = p
        paired = true
        loadSnapshotInfo()
    }

    func pair(_ json: String) throws {
        var err: NSError?
        MobileCheckPairing(json, &err)
        if let err { throw err }
        guard let seed = try Keychain.get(Keychain.identity) else { return }
        try open(seed: seed, pairing: json)
        try Keychain.set(Keychain.pairing, Data(json.utf8))
        start()
        Task { await updateSnapshot() }
    }

    func unpair() {
        stop()
        Keychain.delete(Keychain.pairing)
        try? FileManager.default.removeItem(atPath: Self.dataDir)
        phone = nil
        paired = false
        requests = []
        snapshot = nil
    }

    private func loadSnapshotInfo() {
        guard let phone, let data = phone.snapshotInfo().data(using: .utf8), !data.isEmpty else {
            snapshot = nil
            return
        }
        snapshot = try? decoder.decode(SnapshotInfo.self, from: data)
    }

    func updateSnapshot() async {
        guard let phone else { return }
        let result: Result<Void, Error> = await Task.detached {
            var changed = ObjCBool(false)
            do {
                try phone.updateSnapshot(&changed)
                return .success(())
            } catch {
                return .failure(error)
            }
        }.value
        if case .failure(let error) = result {
            lastError = "Snapshot: \(error.localizedDescription)"
        }
        loadSnapshotInfo()
    }

    /// Polls the Mac while the app is in front.
    func start() {
        guard let phone, pollTask == nil else { return }
        pollTask = Task { [weak self] in
            var failures = 0
            while !Task.isCancelled {
                let result: Result<String, Error> = await Task.detached {
                    var err: NSError?
                    let json = phone.wait(&err)
                    if let err { return .failure(err) }
                    return .success(json)
                }.value
                if Task.isCancelled { break }
                guard let self else { return }
                switch result {
                case .success(let json):
                    failures = 0
                    self.connected = true
                    if let list = try? decoder.decode([PendingRequest].self, from: Data(json.utf8)) {
                        if list.contains(where: { r in !self.requests.contains { $0.id == r.id } }) {
                            UINotificationFeedbackGenerator().notificationOccurred(.warning)
                        }
                        self.requests = list
                    }
                case .failure(let error):
                    failures += 1
                    self.connected = false
                    if failures > 1 { self.lastError = error.localizedDescription }
                    try? await Task.sleep(for: .seconds(min(30, 2 * failures)))
                }
            }
        }
    }

    func stop() {
        pollTask?.cancel()
        pollTask = nil
        phone?.cancel()
        connected = false
    }

    func answer(_ request: PendingRequest, approve: Bool) async {
        guard let phone else { return }
        if approve {
            let ok = await authenticate(reason: "Approve \(request.command) of \(request.refs.count == 1 ? request.refs[0] : "\(request.refs.count) secrets")")
            guard ok else { return }
        }
        busy.insert(request.id)
        defer { busy.remove(request.id) }
        let id = request.id
        let result: Result<Void, Error> = await Task.detached {
            do {
                try phone.answer(id, approved: approve)
                return .success(())
            } catch {
                return .failure(error)
            }
        }.value
        switch result {
        case .success:
            requests.removeAll { $0.id == id }
        case .failure(let error):
            lastError = error.localizedDescription
        }
    }

    private func authenticate(reason: String) async -> Bool {
        #if targetEnvironment(simulator)
        // The simulator has no passcode to fall back on, and never real keys.
        if ProcessInfo.processInfo.environment["OPCLI_PAIRING"] != nil { return true }
        #endif
        let context = LAContext()
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }
}
