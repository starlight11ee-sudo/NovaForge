import Foundation

/// Helpers for masking emails, serials etc. in logs/UI.
/// Port of: the original main module `_mask_text` / `_mask_email`
public enum Masking {
    public static func maskText(_ text: String?, keepStart: Int = 4, keepEnd: Int = 3) -> String {
        let s = text ?? ""
        if s.isEmpty { return "" }
        let chars = Array(s)
        if chars.count <= keepStart + keepEnd {
            return chars.count > 2 ? String(chars[0..<2]) + "****" : "****"
        }
        return String(chars[0..<keepStart]) + "****" + String(chars[(chars.count - keepEnd)...])
    }

    public static func maskEmail(_ email: String?) -> String {
        let s = email ?? ""
        guard let at = s.firstIndex(of: "@") else {
            return maskText(s, keepStart: 3, keepEnd: 2)
        }
        let local = String(s[s.startIndex..<at])
        let domain = String(s[s.index(after: at)...])
        return "\(maskText(local, keepStart: 3, keepEnd: 1))@\(maskText(domain, keepStart: 2, keepEnd: 3))"
    }
}
