import SwiftUI

/// Account step 2: Apple ID (Python UI layout).
struct AppleIDCard: View {
    @ObservedObject var apple: AppleLoginService
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""

    private var pill: (text: String, done: Bool) {
        switch apple.phase {
        case .signedIn: return ("Done", true)
        case .working, .needsCode: return ("Working", false)
        case .idle, .failed: return ("Pending", false)
        }
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                StepHeader(title: "Apple ID",
                           pill: pill.text, done: pill.done)
                content
            }
        }
    }

    /// Masked like the Python UI: gal****1@ic****com.
    static func maskedEmail(_ email: String) -> String {
        func mask(_ text: String, _ keepStart: Int, _ keepEnd: Int) -> String {
            if text.count <= keepStart + keepEnd {
                return text.count > 2 ? String(text.prefix(2)) + "****" : "****"
            }
            return String(text.prefix(keepStart)) + "****"
                + String(text.suffix(keepEnd))
        }
        let parts = email.split(separator: "@", maxSplits: 1)
        guard parts.count == 2 else { return mask(email, 3, 2) }
        return mask(String(parts[0]), 3, 1) + "@" + mask(String(parts[1]), 2, 3)
    }

    @ViewBuilder private var content: some View {
        switch apple.phase {
        case .idle: form(error: nil)
        case .failed(let m): form(error: m)

        case .working(let s):
            HStack(spacing: 10) {
                ProgressView().tint(theme.accent(for: scheme))
                Text(s).font(.footnote).foregroundStyle(.primary)
            }
            Text("This can take up to a minute: it tries several sign-in servers.")
                .font(.caption).foregroundStyle(Color.primary.opacity(0.65))

        case .needsCode:
            if let p = apple.prompt {
                Text(p.message).font(.footnote).foregroundStyle(.primary)
                TextField("6-digit code", text: $code)
                    .keyboardType(.numberPad).textContentType(.oneTimeCode)
                    .font(.system(.title3, design: .monospaced))
                    .foregroundStyle(.primary)
                    .padding(12)
                    .background(.ultraThinMaterial,
                                in: RoundedRectangle(cornerRadius: 14))
                Button("Submit code") {
                    let c = code; code = ""; apple.answer(c)
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(code.filter(\.isNumber).count < 6)
                ForEach(p.options, id: \.answer) { o in
                    Button(o.label) { code = ""; apple.answer(o.answer) }
                        .buttonStyle(GhostButtonStyle())
                }
                Button("Cancel") { apple.answer(nil) }
                    .font(.footnote).foregroundStyle(Color.primary.opacity(0.7))
            }

        case .signedIn(let mail):
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Signed in as").font(.footnote)
                        .foregroundStyle(Color.primary.opacity(0.75))
                    Text(Self.maskedEmail(mail))
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(theme.accent(for: scheme))
                }
                Spacer()
                Button("Switch") { apple.signOut() }
                    .buttonStyle(SmallPillButtonStyle())
            }
            if let a = apple.account {
                Text(a.xcodeToken.isEmpty ? "No Xcode token" : "Xcode token ready")
                    .font(.caption).foregroundStyle(Color.primary.opacity(0.65))
            }
        }
    }

    @ViewBuilder private func form(error: String?) -> some View {
        if let error {
            Text(error).font(.footnote).foregroundStyle(.red)
        }
        TextField("Apple ID email", text: $email)
            .textContentType(.username).keyboardType(.emailAddress)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
            .foregroundStyle(.primary)
            .padding(12)
            .background(.ultraThinMaterial,
                        in: RoundedRectangle(cornerRadius: 14))
        SecureField("Password", text: $password)
            .textContentType(.password)
            .foregroundStyle(.primary)
            .padding(12)
            .background(.ultraThinMaterial,
                        in: RoundedRectangle(cornerRadius: 14))
        Text("The password only goes to Apple. It is not saved.")
            .font(.caption).foregroundStyle(Color.primary.opacity(0.65))
        Button("Sign in (2FA)") {
            let e = email, p = password; password = ""
            apple.login(email: e, password: p)
        }
        .buttonStyle(PrimaryButtonStyle())
        .disabled(email.isEmpty || password.isEmpty)
    }
}
