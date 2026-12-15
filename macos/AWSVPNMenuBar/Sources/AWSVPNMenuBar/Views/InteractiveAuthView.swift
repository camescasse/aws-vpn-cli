import AWSVPNMenuBarCore
import SwiftUI

/// Contextual controls for the states that wait for the user:
/// browser sign-in, username and password, MFA challenge and key passphrase.
struct InteractiveAuthView: View {
    @ObservedObject var model: VPNViewModel

    @ViewBuilder
    var body: some View {
        switch model.status.state {
        case .awaitingAuth:
            BrowserSignInCallout(
                canOpen: model.status.authWebURL != nil,
                open: { model.openAuthURL() }
            )
        case .awaitingCredentials:
            if let prompt = CredentialPrompt(status: model.status) {
                CredentialsForm(
                    prompt: prompt,
                    profile: model.status.profile,
                    initialUsername: model.rememberedUsername(for: model.status.profile),
                    isSubmitting: model.isSubmittingAuth,
                    submitCredentials: { model.submitCredentials(username: $0, password: $1) },
                    submitResponse: { model.submitResponse($0, to: prompt) },
                    cancel: { model.disconnect() }
                )
                // A new prompt gets empty fields.
                .id("\(model.status.sessionID ?? "")|\(prompt.title)")
            }
        default:
            EmptyView()
        }
    }
}

private struct BrowserSignInCallout: View {
    let canOpen: Bool
    let open: () -> Void

    var body: some View {
        CalloutView(
            symbol: "person.badge.key.fill",
            tint: .orange,
            title: "Finish Sign-In in Your Browser",
            message: "The VPN connects when you sign in.",
            showsProgress: true
        ) {
            Button(action: open) {
                Text("Open Sign-In in Browser")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .disabled(!canOpen)
        }
    }
}

private struct CredentialsForm: View {
    private enum Field: Hashable {
        case username
        case secret
    }

    let prompt: CredentialPrompt
    let profile: String?
    let initialUsername: String
    let isSubmitting: Bool
    let submitCredentials: (_ username: String, _ password: String) -> Void
    let submitResponse: (_ response: String) -> Void
    let cancel: () -> Void

    @State private var username = ""
    @State private var secret = ""
    @FocusState private var focus: Field?

    var body: some View {
        CalloutView(symbol: symbol, tint: .orange, title: title, message: message) {
            VStack(spacing: 6) {
                if prompt == .usernamePassword {
                    TextField("Username", text: $username)
                        .textContentType(.username)
                        .focused($focus, equals: .username)
                        .onSubmit { focus = .secret }
                }
                secretField
                    .focused($focus, equals: .secret)
                    .onSubmit(submit)

                HStack(spacing: 8) {
                    Button(action: cancel) {
                        Text("Cancel")
                            .frame(maxWidth: .infinity)
                    }
                    .keyboardShortcut(.cancelAction)

                    Button(action: submit) {
                        Text(isSubmitting ? progressTitle : submitTitle)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit)
                }
                .padding(.top, 2)
            }
            .textFieldStyle(.roundedBorder)
            .disabled(isSubmitting)
        }
        .task {
            username = initialUsername
            focus = (prompt == .usernamePassword && initialUsername.isEmpty) ? .username : .secret
        }
    }

    @ViewBuilder
    private var secretField: some View {
        if prompt.isSecret {
            SecureField(secretPlaceholder, text: $secret)
                .textContentType(prompt == .usernamePassword ? .password : nil)
        } else {
            TextField(secretPlaceholder, text: $secret)
                .textContentType(.oneTimeCode)
        }
    }

    private var canSubmit: Bool {
        guard !isSubmitting, !secret.isEmpty else { return false }
        return prompt != .usernamePassword || !username.isEmpty
    }

    private func submit() {
        guard canSubmit else { return }
        let value = secret
        secret = ""
        if prompt == .usernamePassword {
            submitCredentials(username, value)
        } else {
            submitResponse(value)
        }
    }

    // MARK: - Text

    private var symbol: String {
        switch prompt {
        case .usernamePassword: return "person.crop.circle.fill"
        case .challenge: return "lock.rotation"
        case .keyPassphrase: return "key.fill"
        }
    }

    private var title: String {
        switch prompt {
        case .usernamePassword:
            return profile.map { "Sign In to \($0)" } ?? "Sign In"
        case .challenge:
            return "Verification Required"
        case .keyPassphrase:
            return "Unlock Private Key"
        }
    }

    private var message: String? {
        switch prompt {
        case .usernamePassword: return "Enter your directory username and password."
        case .challenge: return prompt.title
        case .keyPassphrase: return "The private key of this profile is encrypted."
        }
    }

    private var secretPlaceholder: String {
        switch prompt {
        case .usernamePassword: return "Password"
        case .challenge: return "Response"
        case .keyPassphrase: return "Passphrase"
        }
    }

    private var submitTitle: String {
        switch prompt {
        case .usernamePassword: return "Sign In"
        case .challenge: return "Submit"
        case .keyPassphrase: return "Unlock"
        }
    }

    private var progressTitle: String {
        switch prompt {
        case .usernamePassword: return "Signing In…"
        case .challenge: return "Submitting…"
        case .keyPassphrase: return "Unlocking…"
        }
    }
}
