import CryptoKit
import Foundation

enum AuthSignInMath {
    static func sha256Hex(_ raw: String) -> String {
        SHA256.hash(data: Data(raw.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func facebookExpiresAt(_ date: Date) -> Int {
        Int(date.timeIntervalSince1970 * 1000)
    }
}
