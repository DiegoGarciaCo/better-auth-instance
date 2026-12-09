// IdentityPasskeys: the system passkey sheet (Face ID / Touch ID) for IdentityAuth. Copy it next
// to IdentityAuth.swift. The app needs the associated domain `webcredentials:<identity host>` in
// its entitlements, and the identity service must list the app in APPLE_APP_IDS.
//
//   let session = try await IdentityPasskeys.signIn(auth)           // returns a session token
//   try await IdentityPasskeys.add(auth, session: token, name: "iPhone")

import AuthenticationServices
import UIKit

@MainActor
public final class IdentityPasskeys: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private var continuation: CheckedContinuation<ASAuthorization, Error>?

    /// Sign in with a passkey saved for the identity domain (nothing to type).
    public static func signIn(_ auth: IdentityAuth) async throws -> String {
        let o = try await auth.passkeySignInOptions()
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: o.rpID)
        let request = provider.createCredentialAssertionRequest(challenge: o.challenge)
        let result = try await IdentityPasskeys().perform(request)
        guard let c = result.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
            throw IdentityError.noAccount
        }
        return try await auth.finishPasskeySignIn(credentialID: c.credentialID, clientDataJSON: c.rawClientDataJSON,
                                                  authenticatorData: c.rawAuthenticatorData, signature: c.signature,
                                                  userID: c.userID)
    }

    /// Adds a passkey to the signed-in account (offer it right after a code sign-in).
    public static func add(_ auth: IdentityAuth, session: String, name: String) async throws {
        let o = try await auth.passkeyRegistrationOptions(session: session)
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: o.rpID)
        let request = provider.createCredentialRegistrationRequest(challenge: o.challenge, name: o.userName ?? name,
                                                                   userID: o.userID ?? Data())
        let result = try await IdentityPasskeys().perform(request)
        guard let c = result.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
              let attestation = c.rawAttestationObject else {
            throw IdentityError.server(0, "The passkey wasn't created.")
        }
        try await auth.finishPasskeyRegistration(session: session, credentialID: c.credentialID,
                                                 clientDataJSON: c.rawClientDataJSON, attestationObject: attestation,
                                                 name: name)
    }

    /// True when the person closed the sheet (not an error to show).
    public static func wasCancelled(_ error: Error) -> Bool {
        (error as? ASAuthorizationError)?.code == .canceled
    }

    private func perform(_ request: ASAuthorizationRequest) async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { cont in
            continuation = cont
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    public func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        continuation?.resume(returning: authorization)
        continuation = nil
    }

    public func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        continuation?.resume(throwing: error)
        continuation = nil
    }

    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? ASPresentationAnchor()
    }
}
