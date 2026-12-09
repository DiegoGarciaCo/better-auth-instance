// IdentityAuth: sign-in against the Along the Fox identity service (Better Auth) from a native
// app. Copy this file into the app (it's shared by Rehoboth, Plumbline and the agent app).
//
// Flow: sendCode(phone) → verify(phone, code) returns a session token (keep it in the Keychain,
// one per account) → token(for: session) returns a 15-minute JWT for the app's own API, cached
// until a minute before it expires. Sign in with Apple works for people who linked Apple after a
// phone sign-in (linkApple). Foundation only.

import Foundation

public enum IdentityError: Error, LocalizedError, Equatable {
    case invalidPhone
    case wrongCode          // wrong, expired or used up; also what an unknown phone gets
    case tooManyAttempts
    case rateLimited
    case noAccount          // Apple sign-in for someone who never linked Apple
    case signedOut          // the session was revoked or expired: sign in again
    case server(Int, String)

    public var errorDescription: String? {
        switch self {
        case .invalidPhone: return "Enter a 10-digit mobile number."
        case .wrongCode: return "That code didn't work. Check it, or send a new one."
        case .tooManyAttempts: return "Too many tries with that code. Send a new one."
        case .rateLimited: return "Too many tries. Wait a minute and try again."
        case .noAccount: return "There's no account linked to this Apple ID yet. Sign in with your phone number first."
        case .signedOut: return "You've been signed out. Sign in again."
        case .server(_, let m): return m.isEmpty ? "Something went wrong. Try again." : m
        }
    }
}

public actor IdentityAuth {
    public let baseURL: URL
    private let session: URLSession
    private var cache: [String: (token: String, expires: Date)] = [:]

    /// baseURL is the service's public address, e.g. https://id.alongthefox.com
    public init(baseURL: URL, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.session = session
    }

    /// E.164 for US numbers typed any way ("(630) 555-0101" → "+16305550101"); nil if it isn't one.
    public static func e164(_ raw: String) -> String? {
        let t = raw.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("+"), t.dropFirst().allSatisfy(\.isNumber), (8...15).contains(t.count - 1) { return t }
        let d = t.filter(\.isNumber)
        if d.count == 10 { return "+1" + d }
        if d.count == 11, d.hasPrefix("1") { return "+" + d }
        return nil
    }

    /// Texts a sign-in code. Answers the same for unknown numbers (they just never get a text).
    public func sendCode(phone: String) async throws {
        guard let p = Self.e164(phone) else { throw IdentityError.invalidPhone }
        _ = try await post("api/auth/phone-number/send-otp", ["phoneNumber": p], bearer: nil)
    }

    /// Checks the code; returns the session token to keep in the Keychain.
    public func verify(phone: String, code: String) async throws -> String {
        guard let p = Self.e164(phone) else { throw IdentityError.invalidPhone }
        let (_, headers) = try await post("api/auth/phone-number/verify", ["phoneNumber": p, "code": code], bearer: nil)
        guard let token = headers["set-auth-token"], !token.isEmpty else { throw IdentityError.server(500, "No session came back.") }
        return token
    }

    /// Signs in with Apple's identity token (from ASAuthorizationAppleIDCredential) for an account
    /// that already linked Apple. Returns the session token.
    public func signInWithApple(identityToken: String, nonce: String?) async throws -> String {
        var idToken: [String: String] = ["token": identityToken]
        if let nonce { idToken["nonce"] = nonce }
        let body: [String: Any] = ["provider": "apple", "idToken": idToken, "disableRedirect": true]
        do {
            let (_, headers) = try await post("api/auth/sign-in/social", body, bearer: nil)
            guard let token = headers["set-auth-token"], !token.isEmpty else { throw IdentityError.noAccount }
            return token
        } catch IdentityError.server(let status, _) where status == 403 || status == 401 || status == 400 {
            throw IdentityError.noAccount
        }
    }

    /// Links Apple to the signed-in account, so Sign in with Apple works next time.
    public func linkApple(session token: String, identityToken: String, nonce: String?) async throws {
        var idToken: [String: String] = ["token": identityToken]
        if let nonce { idToken["nonce"] = nonce }
        _ = try await post("api/auth/link-social", ["provider": "apple", "idToken": idToken, "disableRedirect": true], bearer: token)
    }

    /// A JWT for the app's own API (cached until a minute before it expires).
    public func token(for sessionToken: String) async throws -> String {
        if let c = cache[sessionToken], c.expires > Date().addingTimeInterval(60) { return c.token }
        var req = URLRequest(url: baseURL.appendingPathComponent("api/auth/token"))
        req.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await session.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 401 {
            cache[sessionToken] = nil
            throw IdentityError.signedOut
        }
        try Self.check(status, data)
        struct T: Decodable { let token: String }
        let jwt = try JSONDecoder().decode(T.self, from: data).token
        cache[sessionToken] = (jwt, Self.expiry(of: jwt) ?? Date().addingTimeInterval(10 * 60))
        return jwt
    }

    /// Forget a cached JWT (the API said 401: the token may be stale after a team change).
    public func dropCachedToken(for sessionToken: String) {
        cache[sessionToken] = nil
    }

    /// Ends the session on the server (the app also deletes it from the Keychain).
    public func signOut(session sessionToken: String) async {
        cache[sessionToken] = nil
        _ = try? await post("api/auth/sign-out", [String: String](), bearer: sessionToken)
    }

    // MARK: - Plumbing

    private func post(_ path: String, _ body: Any, bearer: String?) async throws -> (Data, [String: String]) {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let bearer { req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, resp) = try await session.data(for: req)
        let http = resp as? HTTPURLResponse
        try Self.check(http?.statusCode ?? 0, data)
        var headers: [String: String] = [:]
        for (k, v) in http?.allHeaderFields ?? [:] {
            if let k = k as? String, let v = v as? String { headers[k.lowercased()] = v }
        }
        return (data, headers)
    }

    private static func check(_ status: Int, _ data: Data) throws {
        guard !(200..<300).contains(status) else { return }
        struct E: Decodable { let code: String?; let message: String? }
        let e = try? JSONDecoder().decode(E.self, from: data)
        switch (status, e?.code ?? "") {
        case (429, _): throw IdentityError.rateLimited
        case (_, "INVALID_OTP"), (_, "OTP_EXPIRED"), (_, "OTP_NOT_FOUND"): throw IdentityError.wrongCode
        case (_, "TOO_MANY_ATTEMPTS"): throw IdentityError.tooManyAttempts
        case (_, "INVALID_PHONE_NUMBER"): throw IdentityError.invalidPhone
        case (_, "NO_ACCOUNT"): throw IdentityError.noAccount
        case (401, _): throw IdentityError.signedOut
        default: throw IdentityError.server(status, e?.message ?? "")
        }
    }

    /// The JWT's exp claim (no signature check: the server checks it).
    static func expiry(of jwt: String) -> Date? {
        let parts = jwt.split(separator: ".")
        guard parts.count == 3 else { return nil }
        var b64 = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let exp = obj["exp"] as? Double else { return nil }
        return Date(timeIntervalSince1970: exp)
    }
}
