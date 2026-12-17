import Foundation
import Security

/// The app's secrets, in the keychain: the phone's identity key and the
/// pairing (which holds the accounts' keys). Only on this device, and only
/// while it has a passcode: they are never in a backup.
enum Keychain {
    static let identity = "identity-seed"
    static let pairing = "pairing"

    private static func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.jeremyschlatter.opcli.phone",
            kSecAttrAccount as String: account,
        ]
    }

    static func get(_ account: String) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        return out as? Data
    }

    static func set(_ account: String, _ data: Data) throws {
        delete(account)
        var q = query(account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    static func delete(_ account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}

struct KeychainError: LocalizedError {
    let status: OSStatus
    var errorDescription: String? {
        let msg = SecCopyErrorMessageString(status, nil) as String? ?? "status \(status)"
        return "Keychain: \(msg)"
    }
}
