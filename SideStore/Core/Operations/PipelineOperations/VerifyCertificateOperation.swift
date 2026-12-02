//
//  VerifyCertificateOperation.swift
//  SideStore
//
//  Created by Magesh K on 1/8/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

@preconcurrency import UIKit
import Foundation
import CoreData
import SideSign

final class VerifyCertificateOperation: BasePipelineOperation<InstallAppOperationContext, Void>, @unchecked Sendable {
    private let willResign: Bool
    
    init(context: InstallAppOperationContext, willResign: Bool = true) throws {
        self.willResign = willResign
        try super.init(context: context)
    }
    
    override func execute(parentProgress: Progress?) async throws {
        let startTime = CFAbsoluteTimeGetCurrent()
        debugLog("[VerifyCertificateOperation] execute() started (willResign: \(self.willResign))")
        defer {
            let elapsed = CFAbsoluteTimeGetCurrent() - startTime
            debugLog("[VerifyCertificateOperation] execute() took: \(String(format: "%.3fs", elapsed))")
        }
        try await super.executePreconditionCheck(parentProgress: parentProgress)
        self.setProgress(10)
        
        let team = try await AuthManager.shared.getAuthenticatedTeam()
        
        let bundleID = self.context.targetBundleIdentifier
        let (appName, installedAppSerial, initialStatus) = await self.fetchInstalledAppInitialState(bundleID: bundleID)
        var finalStatus = initialStatus
        
        do {
            // Concurrent app refreshes share the same portal certificate list. Coalesce
            // the request so a refresh group performs one network call per team.
            let teamID = team.identifier
            let portalCertificateSerials: Set<String> = try await TaskChainCoalescer.shared.coalesce(
                key: "verify_portal_certificates_\(teamID)"
            ) {
                let certificates = try await DeveloperPortalProxy.shared.fetchCertificates(team: team)
                return Set(certificates.compactMap { certificate in certificate.serialNumber }.map { serial in
                    let trimmed = serial.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                    let stripped = String(trimmed.drop(while: { character in character == "0" }))
                    return stripped.isEmpty ? "0" : stripped
                })
            }

            self.setProgress(30)
            
            let signingCertificateSerial = self.context.targetSigningCertificate?.serialNumber
            
            debugLog("""
            [VerifyCertificateOperation] Parameter Accountability for '\(appName)' (\(bundleID)):
              • installedAppSerial           : \(installedAppSerial ?? "nil")
              • overrideCertSerial           : \(self.context.overrideSigningCertificate?.serialNumber ?? "nil")
              • activeCertSerial             : \(self.context.activeSigningCertificate?.serialNumber ?? "nil")
              • targetSigningCertSerial      : \(signingCertificateSerial ?? "nil")
              • portalCertificateSerials (\(portalCertificateSerials.count))  : \(Array(portalCertificateSerials))
              • willResign                   : \(self.willResign)
            """)
            
            if !willResign {
                debugLog("[VerifyCertificateOperation] Running in verification-only mode (!willResign) for '\(appName)'...")
                
                guard let installedApp = self.context.installedApp else {
                    throw OperationError.invalidParameters("VerifyCertificateOperation: installedApp is missing in context.")
                }
                guard let lastSigningCert = CertificateManager.shared.getSigningCertificate(for: installedApp) else {
                    throw OperationError.invalidParameters("Could not locate signing certificate for '\(appName)'.")
                }
                
                let result = await validateCertificate(lastSigningCert, portalCertificateSerials: portalCertificateSerials, signingCertificateSerial: signingCertificateSerial)
                finalStatus = result
                self.context.targetCertStatus = result
                try processValidationResult(result, description: "Target bundle binary certificate", appName: appName, team: team)
                
            } else {
                // resigning branch
                debugLog("[VerifyCertificateOperation] Running in signing mode (resigning) for '\(appName)'...")
                
                var result: CertificateStatus
                var description = "Target signing certificate"
                
                if let target = self.context.targetSigningCertificate {
                    result = await validateCertificate(target.x509, portalCertificateSerials: portalCertificateSerials, signingCertificateSerial: signingCertificateSerial)
                    
                    // If an app-cached serial override (not an explicit profile override) is revoked or expired,
                    // fall back to the current active certificate instead of failing resigning.
                    if self.context.overrideSigningCertificate != nil,
                       self.context.overrideProvisioningProfile == nil,
                       let activeCert = self.context.activeSigningCertificate,
                       normalizedSerial(activeCert.serialNumber) != normalizedSerial(target.serialNumber),
                       (result == .revoked || result == .expired) {
                        debugLog("[VerifyCertificateOperation] Override certificate '\(target.serialNumber)' is \(result); falling back to active certificate '\(activeCert.serialNumber)'.")
                        self.context.overrideSigningCertificate = nil
                        result = await validateCertificate(activeCert.x509, portalCertificateSerials: portalCertificateSerials, signingCertificateSerial: activeCert.serialNumber)
                        description = "Active signing certificate"
                    }
                } else {
                    result = .revoked
                }
                
                let customTeamCheck = isCustomCertificateActive(for: team)
                if !customTeamCheck.isCustom,
                   self.context.overrideProvisioningProfile == nil,
                   (self.context.targetSigningCertificate == nil || result == .revoked || result == .expired) {
                    if let recovered = recoverLocalPortalCertificate(from: portalCertificates, preferredSerial: installedAppSerial) {
                        let recoveredStatus = await validateCertificate(
                            recovered.x509,
                            portalCertificateSerials: portalCertificateSerials,
                            signingCertificateSerial: recovered.serialNumber
                        )
                        if case .valid = recoveredStatus {
                            debugLog("[VerifyCertificateOperation] Recovered active portal signing certificate '\(recovered.serialNumber)' from local keystore.")
                            try? CertificateManager.shared.setActiveCertificate(recovered)
                            self.context.overrideSigningCertificate = nil
                            self.context.activeSigningCertificate = recovered
                            result = recoveredStatus
                            description = "Recovered signing certificate"
                        }
                    }
                    
                    if self.context.targetSigningCertificate == nil || result == .revoked || result == .expired {
                        debugLog("[VerifyCertificateOperation] No local valid portal certificate found; invoking interactive certificate provisioning recovery...")
                        if let provisioned = try await self.context.handler.preflightChecksHandler.resolveRevokedOrMissingCertificate(for: team) {
                            let refreshedPortalSerials: Set<String>
                            if let refreshed = try? await DeveloperPortalProxy.shared.fetchCertificates(team: team) {
                                refreshedPortalSerials = Set(refreshed.compactMap { $0.serialNumber }.map(normalizedSerial))
                            } else {
                                refreshedPortalSerials = portalCertificateSerials.union([normalizedSerial(provisioned.serialNumber)])
                            }
                            self.context.overrideSigningCertificate = nil
                            self.context.activeSigningCertificate = provisioned
                            result = await validateCertificate(
                                provisioned.x509,
                                portalCertificateSerials: refreshedPortalSerials,
                                signingCertificateSerial: provisioned.serialNumber
                            )
                            description = "Provisioned signing certificate"
                        }
                    }
                }
                
                guard self.context.targetSigningCertificate != nil else {
                    let certType = self.context.overrideSigningCertificate != nil ? "Override" : "Active"
                    throw OperationError.invalidParameters("\(certType) certificate is missing.")
                }
                
                finalStatus = result
                self.context.targetCertStatus = result
                try processValidationResult(result, description: description, appName: appName, team: team)
            }
            
            await self.persistStateIfChanged(bundleID: bundleID, status: finalStatus, initialStatus: initialStatus)
            self.setProgress(100)
        } catch {
            await self.persistStateIfChanged(bundleID: bundleID, status: finalStatus, initialStatus: initialStatus)
            throw error
        }
    }

    private func normalizedSerial(_ serial: String) -> String {
        let trimmed = serial.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let stripped = String(trimmed.drop(while: { $0 == "0" }))
        return stripped.isEmpty ? "0" : stripped
    }

    private func validateCertificate(_ certificate: ALTX509Certificate,
                                     portalCertificateSerials: Set<String>,
                                     signingCertificateSerial: String?) async -> CertificateStatus {
        if portalCheck(certificate, portalCertificateSerials: portalCertificateSerials) 
        {
            let isCrossSigned: Bool
            if let signingSerial = signingCertificateSerial, !signingSerial.isEmpty {
                isCrossSigned = normalizedSerial(certificate.serialNumber) != normalizedSerial(signingSerial)
            } else {
                isCrossSigned = false
            }
            debugLog("[VerifyCertificateOperation] validateCertificate: Found in portal (isCrossSigned: \(isCrossSigned)).")
            return .valid(isCrossSigned: isCrossSigned)
        }
        
        debugLog("[VerifyCertificateOperation] validateCertificate: Not in portal active list. Falling back to OCSP check...")
        return await ocspCheck(certificate)
    }

    private func portalCheck(_ certificate: ALTX509Certificate, portalCertificateSerials: Set<String>) -> Bool {
        return portalCertificateSerials.contains(normalizedSerial(certificate.serialNumber))
    }

    private func ocspCheck(_ certificate: ALTX509Certificate) async -> CertificateStatus {
        do {
            try await OCSPValidator.validate(certificate)
            debugLog("[VerifyCertificateOperation] ocspCheck: Certificate \(certificate.serialNumber) is valid (assuming cross-signed).")
            return .valid(isCrossSigned: true)
        } catch OCSPValidationError.expired {
            debugLog("[VerifyCertificateOperation] ocspCheck: Certificate \(certificate.serialNumber) is EXPIRED.")
            return .expired
        } catch OCSPValidationError.revoked {
            debugLog("[VerifyCertificateOperation] ocspCheck: Certificate \(certificate.serialNumber) is REVOKED.")
            return .revoked
        } catch {
            debugLog("[VerifyCertificateOperation] ocspCheck: OCSP validation error (\(error)). Assuming cross-signed.")
            return .valid(isCrossSigned: true)
        }
    }
    
    private func fetchInstalledAppInitialState(bundleID: String) async -> (name: String, serial: String?, status: CertificateStatus) {
         await DatabaseManager.shared.persistentContainer.performBackgroundTask { context in
             let predicate = NSPredicate(format: "%K == %@", #keyPath(InstalledApp.bundleIdentifier), bundleID)
             if let installedApp = InstalledApp.first(satisfying: predicate, in: context) {
                 return (installedApp.name, installedApp.certificateSerialNumber, installedApp.certificateStatus)
             }
             return (bundleID, nil, .valid(isCrossSigned: false))
         }
    }
    
    private func persistStateIfChanged(bundleID: String, status: CertificateStatus, initialStatus: CertificateStatus) async {
        guard status != initialStatus else { return }
        
        if let installedApp = self.context.installedApp {
            installedApp.certificateStatus = status
        }
        
        await DatabaseManager.shared.persistentContainer.performBackgroundTask { context in
            let predicate = NSPredicate(format: "%K == %@", #keyPath(InstalledApp.bundleIdentifier), bundleID)
            guard let installedApp = InstalledApp.first(satisfying: predicate, in: context) else {
                self.debugLog("[VerifyCertificateOperation] persistStateIfChanged: App with bundleID '\(bundleID)' not found in database.")
                return
            }
            
            if installedApp.certificateStatus != status {
                self.debugLog("[VerifyCertificateOperation] State changed in database context for \(installedApp.name). New Status: \(status)")
                installedApp.certificateStatus = status
                do {
                    try context.save()
                    self.debugLog("[VerifyCertificateOperation] Saved background context successfully.")
                } catch {
                    self.debugLog("[VerifyCertificateOperation] Failed to save background context: \(error)")
                }
            }
        }
    }
    
    private func recoverLocalPortalCertificate(from portalCertificates: [ALTX509Certificate], preferredSerial: String?) -> ALTCertificate? {
        let preferredNorm = preferredSerial.map(normalizedSerial)
        let prioritizedPortalCerts = portalCertificates.sorted { lhs, rhs in
            let lhsMatches = preferredNorm != nil && normalizedSerial(lhs.serialNumber) == preferredNorm
            let rhsMatches = preferredNorm != nil && normalizedSerial(rhs.serialNumber) == preferredNorm
            return lhsMatches && !rhsMatches
        }
        
        for portalCert in prioritizedPortalCerts {
            if var signable = CertificateManager.shared.getSignableCertificate(for: portalCert.serialNumber, fallbackPassword: portalCert.machineIdentifier),
               normalizedSerial(signable.serialNumber) == normalizedSerial(portalCert.serialNumber) {
                if signable.machineIdentifier == nil {
                    signable.machineIdentifier = portalCert.machineIdentifier
                }
                return signable
            }
        }
        
        let localCerts = CertificateManager.shared.getAllLocalCertificates()
        for portalCert in prioritizedPortalCerts {
            let portalNorm = normalizedSerial(portalCert.serialNumber)
            if var matched = localCerts.first(where: { normalizedSerial($0.serialNumber) == portalNorm }) {
                if matched.machineIdentifier == nil {
                    matched.machineIdentifier = portalCert.machineIdentifier
                }
                return matched
            }
        }
        
        return nil
    }

    private func isCustomCertificateActive(for team: ALTTeam) -> (isCustom: Bool, activeTeamID: String?) {
        var activeTeamID: String? = nil
        var isCustomCertActive = false
        
        if let activeCert = CertificateManager.shared.activeCertificate?.certificate,
           let data = activeCert.data {
            let details = parseCertificate(derData: data)
            let belongsToAuthenticatedTeam = details.subject.contains(team.identifier) || details.issuer.contains(team.identifier)
            if !belongsToAuthenticatedTeam {
                isCustomCertActive = true
                if let ouPart = details.subject.components(separatedBy: ", ").first(where: { $0.hasPrefix("Organizational Unit=") }) {
                    activeTeamID = ouPart.replacingOccurrences(of: "Organizational Unit=", with: "")
                }
            }
        }
        
        return (isCustomCertActive, activeTeamID)
    }

    private func processValidationResult(_ result: CertificateStatus, description: String, appName: String, team: ALTTeam) throws {
        // Check if there is a team ID mismatch with the active certificate
        let customCheck = isCustomCertificateActive(for: team)
        let activeTeamID = customCheck.activeTeamID
        let isCustomCertActive = customCheck.isCustom
        
        switch result {
        case .valid(let isCrossSigned):
            if isCrossSigned {
                debugLog("[VerifyCertificateOperation] \(description) is VALID (cross-signed)")
            } else {
                debugLog("[VerifyCertificateOperation] \(description) is VALID")
            }
        case .revoked:
            debugLog("[VerifyCertificateOperation] \(description) is REVOKED")
            if isCustomCertActive {
                throw OperationError.customCertificateRevoked(
                    appName: appName,
                    activeTeam: activeTeamID ?? "Unknown Custom Team"
                )
            }
            throw OperationError.certificateRevoked(appName: appName)
        case .expired:
            debugLog("[VerifyCertificateOperation] \(description) is EXPIRED")
            if isCustomCertActive {
                throw OperationError.customCertificateExpired(
                    appName: appName,
                    activeTeam: activeTeamID ?? "Unknown Custom Team"
                )
            }
            throw OperationError.certificateExpired(appName: appName)
        }
    }
}
