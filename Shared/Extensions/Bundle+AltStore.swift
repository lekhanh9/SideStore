//
//  Bundle+AltStore.swift
//  AltStore
//
//  Created by Riley Testut on 5/30/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation

private let appGroupsLock = NSLock()
private nonisolated(unsafe) var appGroupsCache: [URL: (modDate: Date?, groups: [String])] = [:]

// @livecontainer
private extension Bundle {
    @objc dynamic static let activeBundle: Bundle = Bundle.main
    @objc dynamic static let storeAppBundleIdentifier = "com.khanh.sidestore"
    @objc dynamic static let appbundleIdentifier = "com.khanh.sidestore"
}

public extension Bundle
{
    struct Info
    {
        public static let activeBundle: Bundle = Bundle.activeBundle
        public static let activeBundleURL: URL = activeBundle.bundleURL
        public static let activeBundleVersion: String = {
            let info = activeBundle.infoDictionary
            let version = (info?["CFBundleShortVersionString"] as? String) ?? "?.?.?"
            let build = (info?["CFBundleVersion"] as? String).map { " (\($0))" } ?? "(????)"
            return NSLocalizedString(String(format: "Version %@%@", version, build), comment: "SideStore Version")
        }()
        public static let activeBundleIdentifier: String = activeBundle.bundleIdentifier!
        public static let storeAppBundleIdentifier = Bundle.storeAppBundleIdentifier
        public static let appbundleIdentifier = Bundle.appbundleIdentifier
 
        public static let certificateID = "ALTCertificateID"
     
        public static let urlTypes = "CFBundleURLTypes"
        public static let exportedUTIs = "UTExportedTypeDeclarations"
        public static let backgroundModes = "UIBackgroundModes"
    }
}

public extension Bundle
{
    var infoPlistURL: URL {
        let infoPlistURL = self.bundleURL.appendingPathComponent("Info.plist")
        return infoPlistURL
    }
    
    var provisioningProfileURL: URL {
        let provisioningProfileURL = self.bundleURL.appendingPathComponent("embedded.mobileprovision")
        return provisioningProfileURL
    }
    
    var certificateURL: URL {
        let certificateURL = self.bundleURL.appendingPathComponent("ALTCertificate.p12")
        return certificateURL
    }
    
    var altstorePlistURL: URL {
        let altstorePlistURL = self.bundleURL.appendingPathComponent("AltStore.plist")
        return altstorePlistURL
    }
}

public extension Bundle
{
    // @livecontainer
    @objc dynamic static let baseAltStoreAppGroupID = "group." + Bundle.Info.appbundleIdentifier

    var appGroups: [String] {
        guard let execURL = self.executableURL else { return [] }

        let modDate = (try? execURL.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate

        return appGroupsLock.withLock {
            if let entry = appGroupsCache[execURL], entry.modDate == modDate {
                return entry.groups
            }

            let groups: [String] = {
                guard let data = Self.extractEmbeddedEntitlementsXMLData(at: execURL),
                      let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
                      let appGroups = plist["com.apple.security.application-groups"] as? [String] else {
                    return []
                }
                return appGroups
            }()

            appGroupsCache[execURL] = (modDate: modDate, groups: groups)
            return groups
        }
    }
    
    // @livecontainer
    @objc dynamic var altstoreAppGroup: String? {
        let appGroup = self.appGroups.first { $0.contains(Bundle.baseAltStoreAppGroupID) }
        return appGroup
    }
    
}

public extension String {
    var isAltStoreAppID: Bool {
        let activeID   = Bundle.Info.activeBundleIdentifier
        let altstoreID = Bundle.Info.appbundleIdentifier
        
        let matchesActiveBundle   = !activeID.isEmpty && self.contains(activeID)
        let matchesAltStoreBundle = !altstoreID.isEmpty && self.contains(altstoreID)
        
        return matchesActiveBundle || matchesAltStoreBundle
    }
}


private extension Bundle {
    static func extractEmbeddedEntitlementsXMLData(at url: URL) -> Data? {
        guard let fileData = try? Data(contentsOf: url), fileData.count >= 32 else {
            return nil
        }

        func readU32LE(_ data: Data, at offset: Int) -> UInt32 {
            data.withUnsafeBytes { raw in
                UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
        }
        func readU32BE(_ data: Data, at offset: Int) -> UInt32 {
            data.withUnsafeBytes { raw in
                UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
        }

        let slice: Data = {
            let magicBE = readU32BE(fileData, at: 0)
            if magicBE == 0xCAFE_BABE {
                let nfat = Int(readU32BE(fileData, at: 4))
                guard nfat > 0, fileData.count >= 8 + nfat * 20 else { return fileData }
                var fallback: Data?
                for i in 0..<nfat {
                    let base = 8 + i * 20
                    let cpuType = readU32BE(fileData, at: base)
                    let off = Int(readU32BE(fileData, at: base + 8))
                    let size = Int(readU32BE(fileData, at: base + 12))
                    guard off >= 0, off + size <= fileData.count else { continue }
                    let candidate = fileData.subdata(in: off..<(off + size))
                    if fallback == nil { fallback = candidate }
                    if cpuType == 0x0100_000C { return candidate }
                }
                return fallback ?? fileData
            }
            return fileData
        }()

        guard slice.count >= 32, readU32LE(slice, at: 0) == 0xFEED_FACF else {
            return nil
        }

        let ncmds = Int(readU32LE(slice, at: 16))
        let sizeofcmds = Int(readU32LE(slice, at: 20))
        let maxCmdOffset = min(slice.count, 32 + sizeofcmds)
        var offset = 32

        for _ in 0..<ncmds {
            guard offset + 8 <= maxCmdOffset else { break }
            let cmd = readU32LE(slice, at: offset)
            let cmdsize = Int(readU32LE(slice, at: offset + 4))
            guard cmdsize >= 8, offset + cmdsize <= maxCmdOffset else { break }

            if cmd == 0x1D, cmdsize >= 16 { // LC_CODE_SIGNATURE
                let sigOff = Int(readU32LE(slice, at: offset + 8))
                let sigSize = Int(readU32LE(slice, at: offset + 12))
                guard sigOff >= 0, sigSize >= 12, sigOff + sigSize <= slice.count else { return nil }
                guard readU32BE(slice, at: sigOff) == 0xFADE_0CC0 else { return nil }
                let count = Int(readU32BE(slice, at: sigOff + 8))
                guard sigOff + 12 + count * 8 <= sigOff + sigSize else { return nil }
                for idx in 0..<count {
                    let entry = sigOff + 12 + idx * 8
                    let rel = Int(readU32BE(slice, at: entry + 4))
                    let blobOff = sigOff + rel
                    guard blobOff + 8 <= sigOff + sigSize else { continue }
                    let blobMagic = readU32BE(slice, at: blobOff)
                    let blobLen = Int(readU32BE(slice, at: blobOff + 4))
                    if blobMagic == 0xFADE_7171, blobLen >= 8, blobOff + blobLen <= sigOff + sigSize {
                        return slice.subdata(in: (blobOff + 8)..<(blobOff + blobLen))
                    }
                }
                return nil
            }
            offset += cmdsize
        }
        return nil
    }
}
