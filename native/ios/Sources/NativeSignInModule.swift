import AppTrackingTransparency
import AuthenticationServices
import FacebookCore
import Foundation
import GoogleSignIn
import NativeShell
import FacebookLogin
import UIKit

@MainActor
final class NativeSignInModule: NSObject {
    static let supersededMessage = "cancelled: superseded by a new nativeSignIn call"

    private weak var anchorView: UIView?
    private var appleFlow: AppleSignInFlow?
    private var facebookFlow: FacebookSignInFlow?

    func register(on app: NshAppView, anchorView: UIView) {
        self.anchorView = anchorView
        app.handle("auth.nativeSignIn") { [weak self] data, reply in
            self?.nativeSignIn(data: data, reply: reply)
        }
        app.handle("auth.nativeSignOut") { [weak self] data, reply in
            self?.nativeSignOut(data: data, reply: reply)
        }
    }

    private func nativeSignIn(data: Any?, reply: NshHostReply) {
        guard let args = data as? [String: Any], let provider = args["provider"] as? String else {
            reply.reject("auth.nativeSignIn expects {provider: \"google\"|\"apple\"|\"facebook\"}")
            return
        }
        guard let nonce = args["nonce"] as? String, !nonce.isEmpty else {
            reply.reject("auth.nativeSignIn expects {nonce} (the raw nonce from the core)")
            return
        }
        let scopes = args["scopes"] as? [String]
        switch provider {
        case "google": google(nonce: nonce, scopes: scopes, reply: reply)
        case "apple": apple(nonce: nonce, reply: reply)
        case "facebook": facebook(nonce: nonce, scopes: scopes, reply: reply)
        default: reply.reject("auth.nativeSignIn: unknown provider \(provider)")
        }
    }

    private func nativeSignOut(data: Any?, reply: NshHostReply) {
        guard let provider = (data as? [String: Any])?["provider"] as? String else {
            reply.reject("auth.nativeSignOut expects {provider: \"google\"|\"apple\"|\"facebook\"}")
            return
        }
        switch provider {
        case "google": GIDSignIn.sharedInstance.signOut()
        case "facebook": LoginManager().logOut()
        case "apple": break
        default:
            reply.reject("auth.nativeSignOut: unknown provider \(provider)")
            return
        }
        reply.resolve(["ok": true])
    }

    private func google(nonce: String, scopes: [String]?, reply: NshHostReply) {
        let info = Bundle.main.infoDictionary ?? [:]
        guard let clientID = info["GIDClientID"] as? String, !clientID.isEmpty else {
            reply.reject("auth.nativeSignIn google: GIDClientID missing from Info.plist")
            return
        }
        let serverClientID = (info["GIDServerClientID"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        GIDSignIn.sharedInstance.configuration = GIDConfiguration(
            clientID: clientID,
            serverClientID: serverClientID
        )
        guard let presenting = Self.presentingViewController(from: anchorView) else {
            reply.reject("auth.nativeSignIn google: no view controller to present from")
            return
        }
        GIDSignIn.sharedInstance.signIn(
            withPresenting: presenting,
            hint: nil,
            additionalScopes: scopes,
            nonce: nonce
        ) { result, error in
            if let error {
                if Self.isGoogleCancel(error) {
                    reply.reject("cancelled")
                } else {
                    reply.reject(error.localizedDescription)
                }
                return
            }
            guard let result, let idToken = result.user.idToken?.tokenString else {
                reply.reject("google sign-in returned no id token")
                return
            }
            let grantedScopes: [String] = result.user.grantedScopes ?? scopes ?? []
            var payload: [String: Any] = [
                "provider": "google",
                "idToken": idToken,
                "nonce": nonce,
                "scopes": grantedScopes,
            ]
            if let code = result.serverAuthCode {
                payload["serverAuthCode"] = code
            }
            reply.resolve(payload)
        }
    }

    private static func isGoogleCancel(_ error: Error) -> Bool {
        let nsError = error as NSError
        return nsError.domain == kGIDSignInErrorDomain as String
            && nsError.code == GIDSignInError.Code.canceled.rawValue
    }

    private func apple(nonce: String, reply: NshHostReply) {
        appleFlow?.supersede()
        appleFlow = nil
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = [.fullName, .email]
        request.nonce = AuthSignInMath.sha256Hex(nonce)
        let flow = AppleSignInFlow(
            rawNonce: nonce,
            controller: ASAuthorizationController(authorizationRequests: [request]),
            anchorView: anchorView,
            reply: reply
        )
        appleFlow = flow
        flow.onFinish = { [weak self, weak flow] in
            guard let self, let flow else { return }
            if self.appleFlow === flow { self.appleFlow = nil }
        }
        flow.start()
    }

    private func facebook(nonce: String, scopes: [String]?, reply: NshHostReply) {
        guard Settings.shared.appID?.isEmpty == false,
            Settings.shared.clientToken?.isEmpty == false
        else {
            reply.reject("auth.nativeSignIn facebook: FacebookAppID/FacebookClientToken missing — the host app must carry them in Info.plist and initialize the Facebook SDK at launch")
            return
        }
        let permissions = AuthSignInMath.facebookPermissions(scopes)
        let tracking: LoginTracking =
            ATTrackingManager.trackingAuthorizationStatus == .authorized ? .enabled : .limited
        guard
            let configuration = LoginConfiguration(
                permissions: permissions,
                tracking: tracking,
                nonce: nonce,
                messengerPageId: nil,
                authType: nil,
                appSwitch: .disabled
            )
        else {
            reply.reject("auth.nativeSignIn facebook: LoginConfiguration rejected the request")
            return
        }
        guard let presenting = Self.presentingViewController(from: anchorView) else {
            reply.reject("auth.nativeSignIn facebook: no view controller to present from")
            return
        }
        facebookFlow?.supersede()
        facebookFlow = nil
        let flow = FacebookSignInFlow(rawNonce: nonce, permissions: permissions, reply: reply)
        facebookFlow = flow
        flow.onFinish = { [weak self, weak flow] in
            guard let self, let flow else { return }
            if self.facebookFlow === flow { self.facebookFlow = nil }
        }
        flow.start(configuration: configuration, presenting: presenting)
    }

    static func presentingViewController(from anchorView: UIView?) -> UIViewController? {
        guard let window = anchorView?.window else { return nil }
        var top = window.rootViewController
        while let presented = top?.presentedViewController { top = presented }
        return top
    }
}

@MainActor
private protocol NativeSignInFlow: AnyObject {
    func supersede()
}

@MainActor
private final class AppleSignInFlow: NSObject, NativeSignInFlow,
    ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding
{
    var onFinish: (() -> Void)?
    private let rawNonce: String
    private let controller: ASAuthorizationController
    private weak var anchorView: UIView?
    private let reply: NshHostReply
    private var settled = false

    init(
        rawNonce: String,
        controller: ASAuthorizationController,
        anchorView: UIView?,
        reply: NshHostReply
    ) {
        self.rawNonce = rawNonce
        self.controller = controller
        self.anchorView = anchorView
        self.reply = reply
        super.init()
        controller.delegate = self
        controller.presentationContextProvider = self
    }

    func start() {
        controller.performRequests()
    }

    func supersede() {
        settleReply { $0.reject(NativeSignInModule.supersededMessage) }
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        settleReply { reply in
            guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential,
                let tokenData = credential.identityToken,
                let codeData = credential.authorizationCode
            else {
                reply.reject("apple sign-in returned no identityToken or authorizationCode")
                return
            }
            var payload: [String: Any] = [
                "provider": "apple",
                "identityToken": String(decoding: tokenData, as: UTF8.self),
                "authorizationCode": String(decoding: codeData, as: UTF8.self),
                "nonce": rawNonce,
            ]
            if let fullName = AuthSignInMath.appleFullName(credential.fullName) {
                payload["fullName"] = fullName
            }
            if let email = credential.email, !email.isEmpty {
                payload["email"] = email
            }
            reply.resolve(payload)
        }
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        settleReply { reply in
            if (error as? ASAuthorizationError)?.code == .canceled {
                reply.reject("cancelled")
            } else {
                reply.reject(error.localizedDescription)
            }
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        anchorView?.window ?? ASPresentationAnchor()
    }

    private func settleReply(_ settle: (NshHostReply) -> Void) {
        guard !settled else { return }
        settled = true
        settle(reply)
        onFinish?()
    }
}

@MainActor
private final class FacebookSignInFlow: NativeSignInFlow {
    var onFinish: (() -> Void)?
    private let rawNonce: String
    private let permissions: [String]
    private let reply: NshHostReply
    private let manager = LoginManager()
    private var settled = false

    init(rawNonce: String, permissions: [String], reply: NshHostReply) {
        self.rawNonce = rawNonce
        self.permissions = permissions
        self.reply = reply
    }

    func start(configuration: LoginConfiguration, presenting: UIViewController) {
        manager.logIn(viewController: presenting, configuration: configuration) { [weak self] result in
            guard let self else { return }
            switch result {
            case .cancelled:
                self.settleReply { $0.reject("cancelled") }
            case .failed(let error):
                self.settleReply { $0.reject(error.localizedDescription) }
            case .success(let granted, _, let token):
                self.settleReply { reply in
                    var payload: [String: Any] = [
                        "provider": "facebook",
                        "scopes": granted.isEmpty ? self.permissions : granted.map(\.name).sorted(),
                    ]
                    if let tokenString = token?.tokenString {
                        payload["accessToken"] = tokenString
                        if let expiresAt = token?.expirationDate {
                            payload["expiresAt"] = AuthSignInMath.facebookExpiresAt(expiresAt)
                        }
                    } else if let tokenString = AuthenticationToken.current?.tokenString {
                        payload["authenticationToken"] = tokenString
                        payload["nonce"] = self.rawNonce
                    } else {
                        reply.reject("facebook login returned no access token or authentication token")
                        return
                    }
                    reply.resolve(payload)
                }
            }
        }
    }

    func supersede() {
        settleReply { $0.reject(NativeSignInModule.supersededMessage) }
    }

    private func settleReply(_ settle: (NshHostReply) -> Void) {
        guard !settled else { return }
        settled = true
        settle(reply)
        onFinish?()
    }
}
