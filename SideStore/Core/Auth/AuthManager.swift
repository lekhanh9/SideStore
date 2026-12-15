//
//  AuthManager.swift
//  SideStore
//
//  Created by Magesh K on 1/8/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

@preconcurrency import UIKit
import Foundation
import SideSign
import CoreData

public final class AuthManager: @unchecked Sendable {
    public static let shared = AuthManager()
    
    private var portalProxy: DeveloperPortalProxyWithAuth {
        DeveloperPortalProxy.shared as! DeveloperPortalProxyWithAuth
    }
    
    private init() {}
    
    private var team: ALTTeam?
    private var session: ALTAppleAPISession?
    private let stateLock = NSLock()

    public var isAuthenticated: Bool {
        let hasEmail = Keychain.shared.appleIDEmailAddress != nil
        let hasPassword = Keychain.shared.appleIDPassword != nil
        let hasToken = Keychain.shared.appleIDXcodeToken != nil
        return hasEmail && (hasPassword || hasToken)
    }
    
    public var currentAppleID: String? {
        get { Keychain.shared.appleIDEmailAddress }
        set { Keychain.shared.appleIDEmailAddress = newValue }
    }
    
    public var password: String? {
        get { Keychain.shared.appleIDPassword }
        set { Keychain.shared.appleIDPassword = newValue }
    }
    
    public var adsid: String? {
        get { Keychain.shared.appleIDAdsid }
        set { Keychain.shared.appleIDAdsid = newValue }
    }
    
    public var xcodeToken: String? {
        get { Keychain.shared.appleIDXcodeToken }
        set { Keychain.shared.appleIDXcodeToken = newValue }
    }

    public var idmsToken: String? {
        get { Keychain.shared.appleIDIdmsToken }
        set { Keychain.shared.appleIDIdmsToken = newValue }
    }

    public var petToken: String? {
        get { Keychain.shared.appleIDPetToken }
        set { Keychain.shared.appleIDPetToken = newValue }
    }

    public var sessionKey: Data? {
        get { Keychain.shared.appleIDSessionKey }
        set { Keychain.shared.appleIDSessionKey = newValue }
    }

    public var tokenCookie: Data? {
        get { Keychain.shared.appleIDTokenCookie }
        set { Keychain.shared.appleIDTokenCookie = newValue }
    }

    public var xcodeTokenExpirationDate: Date? {
        get {
            guard let raw = Keychain.shared.appleIDTokenExpirationDate else { return nil }
            return ISO8601DateFormatter().date(from: raw)
        }
        set {
            Keychain.shared.appleIDTokenExpirationDate = newValue.map { ISO8601DateFormatter().string(from: $0) }
        }
    }

    public func persistSession(_ session: ALTAppleAPISession) {
        self.adsid = session.dsid
        self.xcodeToken = session.authToken
        self.idmsToken = session.idmsToken
        self.petToken = session.petToken
        self.sessionKey = session.sessionKey
        self.tokenCookie = session.tokenCookie
        self.xcodeTokenExpirationDate = session.expirationDate
        self.stateLock.withLock {
            self.session = session
        }
    }

    private var canSilentlyRefresh: Bool {
        let hasAppTokenCreds = (self.idmsToken != nil || self.petToken != nil)
            && self.sessionKey != nil
            && self.tokenCookie != nil
        let hasCredentials = (self.currentAppleID?.isEmpty == false) && (self.password?.isEmpty == false)
        return hasAppTokenCreds || hasCredentials
    }
    
    public var hasStoredPassword: Bool {
        return Keychain.shared.appleIDPassword != nil
    }
    
    public var hasStoredXcodeToken: Bool {
        return Keychain.shared.appleIDXcodeToken != nil
    }
    
    public func signOut(
        keepCertificate: Bool = false,
        keepAnisetteData: Bool = true,
        keepAnisetteHeaders: Bool = true,
        keepSideSignHeaders: Bool = true
    ) async {
        self.session = nil
        self.team = nil
        if !keepCertificate {
            debugLog("[AuthManager] Clearing signing certificate in cert manager and keychain.")
            CertificateManager.shared.clearActiveCertificate()
            debugLog("[AuthManager] Cleared signing certificate in cert manager and keychain.")

        } else {
            debugLog("[AuthManager] Preserved signing certificate in cert manager and keychain.")
        }
        debugLog("[AuthManager] Clearing account and team info in database.")
        await DatabaseManager.shared.deactivateActiveAccountAndTeam()
        debugLog("[AuthManager] Cleared account and team info in database.")

        debugLog("[AuthManager] Clearing sign-in info from keychain.")
        Keychain.shared.clearSignInInfo(keepAnisetteData: keepAnisetteData)
        debugLog("[AuthManager] Cleared sign-in info from keychain.")

        if !keepAnisetteHeaders {
            debugLog("[AuthManager] Resetting Anisette header customizations to defaults.")
            AnisetteConfigManager.shared.resetToDefaults()
        }

        if !keepSideSignHeaders {
            debugLog("[AuthManager] Resetting SideSign header customizations to defaults.")
            SideSignConfigManager.shared.resetToDefaults()
        }

        AnisetteDataManager.shared.clearCache()
    }
    
    @discardableResult
    public func getAuthenticatedSession() async throws -> ALTAppleAPISession {
        return try await TaskChainCoalescer.shared.coalesce(key: "apple_auth_session") {
            let session = try await self.buildSessionFromKeychain()
            if let exp = self.xcodeTokenExpirationDate,
               Date().addingTimeInterval(180) >= exp,
               self.canSilentlyRefresh,
               let refreshed = try? await self.refreshAuthenticatedSession(failedAuthToken: nil)
            {
                return refreshed
            }
            return session
        }
    }

    @discardableResult
    public func refreshAuthenticatedSession(failedAuthToken: String? = nil) async throws -> ALTAppleAPISession {
        return try await TaskChainCoalescer.shared.coalesce(key: "apple_auth_refresh") {
            // If another concurrent request already rotated the stored token, reuse it directly.
            if let failedAuthToken,
               let currentToken = self.xcodeToken,
               !currentToken.isEmpty,
               currentToken != failedAuthToken
            {
                debugLog("[AuthManager] Detected freshly rotated xcodeToken; rebuilding session with new token.")
                return try await self.buildSessionFromKeychain()
            }

            let anisetteData = try await AnisetteProvider.fetch()
            let xcodeVersion = await AnisetteConfigManager.shared.resolvedXcodeVersion()

            // Tier 1: Renew com.apple.gs.xcode.auth directly via retained GrandSlam idmsToken/petToken + sk + c.
            if let adsid = self.adsid,
               let xcodeToken = self.xcodeToken,
               let sk = self.sessionKey,
               let c = self.tokenCookie,
               (self.idmsToken != nil || self.petToken != nil)
            {
                let staleSession = ALTAppleAPISession(
                    dsid: adsid,
                    authToken: xcodeToken,
                    anisetteData: anisetteData,
                    xcodeVersion: xcodeVersion,
                    expirationDate: self.xcodeTokenExpirationDate,
                    idmsToken: self.idmsToken,
                    petToken: self.petToken,
                    sessionKey: sk,
                    tokenCookie: c
                )
                do {
                    debugLog("[AuthManager] Attempting Tier 1 GrandSlam apptokens refresh (no 2FA)...")
                    let renewed = try await ALTAppleAPI.shared.refreshAuthToken(
                        session: staleSession,
                        anisetteData: anisetteData
                    )
                    self.persistSession(renewed)
                    debugLog("[AuthManager] Tier 1 apptokens refresh succeeded.")
                    return renewed
                } catch DeveloperPortalError.userCancelled {
                    throw DeveloperPortalError.userCancelled
                } catch {
                    debugLog("[AuthManager] Tier 1 apptokens refresh failed (\(error.localizedDescription)); falling back to Tier 2 silent SRP...")
                }
            }

            // Tier 2: Silent SRP re-authentication with stored credentials on already-trusted device.
            guard let appleID = self.currentAppleID, !appleID.isEmpty,
                  let password = self.password, !password.isEmpty else {
                debugLog("[AuthManager] Cannot perform Tier 2 silent re-authentication: missing stored Apple ID credentials.")
                throw OperationError.notAuthenticated
            }

            if !SideSignConfigManager.shared.hasConfigFile() {
                DeveloperPortal.shared.customHeaders.grandSlam.userAgent = Constants.GrandSlam.userAgent
            }

            debugLog("[AuthManager] Attempting Tier 2 silent SRP re-authentication...")
            let authSession = try await ALTAppleAPI.shared.authenticate(
                appleID: appleID,
                password: password,
                anisetteData: anisetteData,
                xcodeVersion: xcodeVersion,
                machinePassword: nil,
                accountRepairHandler: DeveloperPortal.defaultAccountRepairHandler,
                verificationHandler: nil,
                anisetteRefresher: { try await AnisetteProvider.fetch() }
            )
            self.persistSession(authSession.session)
            debugLog("[AuthManager] Tier 2 silent SRP re-authentication succeeded.")
            return authSession.session
        }
    }

    private func buildSessionFromKeychain() async throws -> ALTAppleAPISession {
        guard let adsid = self.adsid,                           // directory services id
              let xcodeToken = self.xcodeToken else             // xcode token
        {
            debugLog("[AuthManager] No stored tokens found.")
            throw OperationError.notAuthenticated
        }
        let anisetteData = try await AnisetteProvider.fetch()   // one time pass
        let xcodeVersion = await AnisetteConfigManager.shared.resolvedXcodeVersion()

        let session = ALTAppleAPISession(
            dsid: adsid,
            authToken: xcodeToken,
            anisetteData: anisetteData,
            xcodeVersion: xcodeVersion,
            expirationDate: self.xcodeTokenExpirationDate,
            idmsToken: self.idmsToken,
            petToken: self.petToken,
            sessionKey: self.sessionKey,
            tokenCookie: self.tokenCookie
        )
        self.stateLock.withLock {
            self.session = session
        }
        return session
    }

    public func getAuthenticatedTeam() async throws -> ALTTeam {
        if let team = self.team {
            return team
        }
        
        let team = try await self.resolveActiveTeam()
        self.team = team
        return team
    }

    private func resolveActiveTeam() async throws -> ALTTeam {
        try await DatabaseManager.shared.persistentContainer.performBackgroundTask { context in
            guard let dbTeam = DatabaseManager.shared.activeTeam(in: context) else {
                throw OperationError.notAuthenticated
            }
            return ALTTeam(identifier: dbTeam.identifier, name: dbTeam.name, type: dbTeam.type)
        }
    }
    
    @discardableResult
    func signIn(
        presentingViewController: UIViewController? = nil,
        skipDeviceRegistration: Bool = false,
        skipCertificateProvisioning: Bool = false,
        skipResign: Bool = false,
        skipHowTos: Bool = false
    ) async throws -> SignInResult {
        let dbBackgroundContext = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        let signInFlowHandler = SignInFlowHandler(presentingViewController: presentingViewController)
        let context = StandaloneOperationContext(
            steps: .signIn,
            dbBackgroundContext: dbBackgroundContext
        )
        
        let signInOperation = try SignInOperation(
            context: context,
            signInHandler: signInFlowHandler,
            anisetteServerHandler: signInFlowHandler,
            skipDeviceRegistration: skipDeviceRegistration,
            skipCertificateProvisioning: skipCertificateProvisioning,
            skipResign: skipResign,
            skipHowTos: skipHowTos
        )
        let result = try await signInOperation.execute()
        self.team = result.team
        self.session = result.session
        return result
    }
    
    
    // Developer Portal Operations
    public func signIn(appleID: String, 
                       password: String, 
                       anisetteData: ALTAnisetteData, 
                       xcodeVersion: String, 
                       machinePassword: String? = nil,
                       accountRepairHandler: DeveloperPortal.AccountRepairHandler = DeveloperPortal.defaultAccountRepairHandler,
                       verificationHandler: DeveloperPortal.VerificationHandler?) async throws -> (ALTAccount, ALTAppleAPISession) 
    {
        return try await self.portalProxy.signIn(
            appleID: appleID, 
            password: password, 
            anisetteData: anisetteData, 
            xcodeVersion: xcodeVersion, 
            machinePassword: machinePassword,
            accountRepairHandler: accountRepairHandler, 
            verificationHandler: verificationHandler
        )
    }
}

fileprivate extension DatabaseManager {
    //TODO: this is not clean, but for now this should be fine, ie we should later make this proper async instead of blocking
    func deactivateActiveAccountAndTeam() async {
        guard self.isStarted else {
            debugLog("[AuthManager] DatabaseManager is not started. Skipping CoreData active account/team deactivation.")
            return
        }
        let bgContext = self.persistentContainer.newBackgroundContext()
        await bgContext.perform {
            if let account = self.activeAccount(in: bgContext) {
                account.isActiveAccount = false
            }
            if let team = self.activeTeam(in: bgContext) {
                team.isActiveTeam = false
            }
            do {
                try bgContext.save()
            } catch {
                debugLog("[AuthManager] Failed to save CoreData context when deactivating active account and team: \(error)")
            }
        }
        
        await self.viewContext.perform {
            self.viewContext.processPendingChanges()
            self.viewContext.refreshAllObjects()
        }
    }
}
