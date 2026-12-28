import CryptoKit
import Foundation

enum AuthSignInMath {
    static func sha256Hex(_ raw: String) -> String {
        SHA256.hash(data: Data(raw.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func facebookExpiresAt(_ date: Date) -> Int {
        Int(date.timeIntervalSince1970 * 1000)
    }

    static func facebookPermissions(_ scopes: [String]?) -> [String] {
        let wanted = (scopes ?? []).filter { !$0.isEmpty && $0 != "openid" }
        return wanted.isEmpty ? ["public_profile", "email"] : wanted
    }

    static func appleFullName(_ components: PersonNameComponents?) -> String? {
        guard let components else { return nil }
        let name = PersonNameComponentsFormatter()
            .string(from: components)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }
}
