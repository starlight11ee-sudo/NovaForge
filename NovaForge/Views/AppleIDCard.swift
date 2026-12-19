import SwiftUI

struct AppleIDCard: View {
    @ObservedObject var apple: AppleLoginService
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Apple ID").font(.headline)
                    Spacer()
                    if case .signedIn = apple.phase { Image(systemName: "checkmark.seal.fill").foregroundStyle(.green) }
                }
                content
            }
        }
    }

    @ViewBuilder private var content: some View {
        switch apple.phase {
        case .idle: form(error: nil)
        case .failed(let m): form(error: m)

        case .working(let s):
            HStack(spacing: 10) { ProgressView(); Text(s).font(.footnote) }
            Text("This can take up to a minute: it tries several sign-in servers.").font(.caption).foregroundStyle(.secondary)

        case .needsCode:
            if let p = apple.prompt {
                Text(p.message).font(.footnote)
                TextField("6-digit code", text: $code)
                    .keyboardType(.numberPad).textContentType(.oneTimeCode)
                    .font(.system(.title3, design: .monospaced))
                    .padding(12).background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                Button("Submit code") { let c = code; code = ""; apple.answer(c) }
                    .buttonStyle(PrimaryButtonStyle()).disabled(code.filter(\.isNumber).count < 6)
                ForEach(p.options, id: \.answer) { o in
                    Button(o.label) { code = ""; apple.answer(o.answer) }.buttonStyle(GhostButtonStyle())
                }
                Button("Cancel") { apple.answer(nil) }.font(.footnote).foregroundStyle(.secondary)
            }

        case .signedIn(let mail):
            Text("Signed in as \(mail)").font(.footnote)
            if let a = apple.account {
                Text(a.xcodeToken.isEmpty ? "No Xcode token" : "Xcode token ready").font(.caption).foregroundStyle(.secondary)
            }
            Button("Sign out") { apple.signOut() }.buttonStyle(GhostButtonStyle())
        }
    }

    @ViewBuilder private func form(error: String?) -> some View {
        if let error { Text(error).font(.footnote).foregroundStyle(.red) }
        TextField("Email", text: $email)
            .textContentType(.username).keyboardType(.emailAddress)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
            .padding(12).background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
        SecureField("Password", text: $password)
            .textContentType(.password)
            .padding(12).background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
        Text("The password only goes to Apple. It is not saved.").font(.caption).foregroundStyle(.secondary)
        Button("Sign in") { let e = email, p = password; password = ""; apple.login(email: e, password: p) }
            .buttonStyle(PrimaryButtonStyle()).disabled(email.isEmpty || password.isEmpty)
    }
}
