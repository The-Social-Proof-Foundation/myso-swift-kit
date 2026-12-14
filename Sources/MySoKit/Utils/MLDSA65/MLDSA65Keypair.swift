//
//  MLDSA65Keypair.swift
//  MySoKit
//
//  Copyright (c) 2026 The Social Proof Foundation, LLC.
//  SPDX-License-Identifier: Apache-2.0
//

import CryptoKit
import CryptoSwift
import Blake2
import Foundation

public enum MLDSA65Error: Error, Equatable {
    case invalidSeed
    case invalidPublicKey
    case invalidSignature
    case invalidDerivationPath
}

/// An ML-DSA-65 (FIPS 204) public key: flag `0x07`, 1952 bytes. Its address is
/// `BLAKE2b-256(0x07 || public key)`.
public struct MLDSA65PublicKey: Equatable, Hashable, Sendable {
    public static let flag: UInt8 = 0x07
    public static let length = 1952

    public let rawRepresentation: Data

    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == Self.length,
              (try? CryptoKit.MLDSA65.PublicKey(rawRepresentation: rawRepresentation)) != nil else {
            throw MLDSA65Error.invalidPublicKey
        }
        self.rawRepresentation = rawRepresentation
    }

    public func toMySoAddress() throws -> String {
        let digest = try Blake2b.hash(size: 32, data: Data([Self.flag]) + rawRepresentation)
        return try Inputs.normalizeMySoAddress(value: digest.hexEncodedString())
    }

    /// Pure ML-DSA-65 verification (empty context) of `signature` over raw `message` bytes.
    public func verify(_ message: Data, signature: Data) -> Bool {
        guard signature.count == MLDSA65Keypair.signatureLength,
              let key = try? CryptoKit.MLDSA65.PublicKey(rawRepresentation: rawRepresentation) else { return false }
        return key.isValidSignature(signature, for: message)
    }

    /// Pure ML-DSA-65 verification, empty context, over the BLAKE2b-256 digest of the intent message.
    public func verifyWithIntent(_ bytes: [UInt8], signature: Data, intent: IntentScope) -> Bool {
        guard let digest = try? MLDSA65Keypair.intentDigest(bytes, intent) else { return false }
        return verify(digest, signature: signature)
    }

    public func verifyPersonalMessage(_ message: [UInt8], signature: Data) -> Bool {
        guard let bytes = try? MLDSA65Keypair.personalMessageBytes(message) else { return false }
        return verifyWithIntent(bytes, signature: signature, intent: .PersonalMessage)
    }
}

/// An ML-DSA-65 key from its 32-byte FIPS 204 seed, the only form stored. Signs the BLAKE2b-256
/// digest of the intent message with pure ML-DSA-65 and an empty context, like every other MySo
/// scheme; the intent separates MySo's domains. Uses CryptoKit, whose seed key generation matches
/// FIPS 204 (shared vectors in `MLDSA65Tests`). Signing is hedged (randomized), as FIPS 204
/// recommends; signatures still verify everywhere.
public struct MLDSA65Keypair: Sendable {
    public static let seedLength = 32
    public static let signatureLength = 3309
    /// SLIP-0010 master key string for ML-DSA-65 (satoshilabs/slips#1968), as fastcrypto and the TS SDK use.
    public static let slip10MasterKey = "ML-DSA-65 seed"
    /// MySo account path for ML-DSA-65 keys (purpose 94, coin type 6976, all hardened).
    public static let defaultDerivationPath = "m/94'/6976'/0'/0'/0'"

    private let privateKey: CryptoKit.MLDSA65.PrivateKey
    public let publicKey: MLDSA65PublicKey

    public init(seed: Data) throws {
        guard seed.count == Self.seedLength,
              let key = try? CryptoKit.MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil) else {
            throw MLDSA65Error.invalidSeed
        }
        self.privateKey = key
        self.publicKey = try MLDSA65PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
    }

    /// Derive from a BIP-39 mnemonic at a hardened SLIP-0010 path (default `m/94'/6976'/0'/0'/0'`).
    public init(mnemonic: String, path: String = MLDSA65Keypair.defaultDerivationPath) throws {
        var seed = try Self.deriveSeed(mnemonic: mnemonic, path: path)
        defer { seed.resetBytes(in: 0..<seed.count) }
        try self.init(seed: seed)
    }

    /// The 32-byte FIPS 204 seed (keep it secret).
    public var seed: Data { privateKey.seedRepresentation }

    public func toMySoAddress() throws -> String { try publicKey.toMySoAddress() }

    /// Raw signature over `bytes` (no intent, no hashing).
    public func sign(_ bytes: Data) throws -> Data {
        try privateKey.signature(for: bytes)
    }

    /// Raw 3309-byte signature over the intent digest of `bytes`.
    public func signWithIntent(_ bytes: [UInt8], _ intent: IntentScope) throws -> Data {
        try sign(try Self.intentDigest(bytes, intent))
    }

    public func signTransaction(_ transactionData: [UInt8]) throws -> Data {
        try signWithIntent(transactionData, .TransactionData)
    }

    public func signPersonalMessage(_ message: [UInt8]) throws -> Data {
        try signWithIntent(try Self.personalMessageBytes(message), .PersonalMessage)
    }

    /// Serialized SimpleSignature `0x07 || signature || public key` (base64), as transactions carry it.
    public func serializedSignature(_ signature: Data) -> String {
        (Data([MLDSA65PublicKey.flag]) + signature + publicKey.rawRepresentation).base64EncodedString()
    }

    /// SimpleSignature (base64) over the raw UTF-8 `message`, as the salt service verifies
    /// account registration and lookup messages (no intent).
    public func simpleSignature(utf8 message: String) throws -> String {
        serializedSignature(try sign(Data(message.utf8)))
    }

    static func intentDigest(_ bytes: [UInt8], _ intent: IntentScope) throws -> Data {
        try Blake2b.hash(size: 32, data: RawSigner.messageWithIntent(intent, Data(bytes)))
    }

    static func personalMessageBytes(_ message: [UInt8]) throws -> [UInt8] {
        let ser = Serializer()
        try ser.sequence(message, Serializer.u8)
        return [UInt8](ser.output())
    }

    /// SLIP-0010 node secret at `path` under the ML-DSA-65 master key: the FIPS 204 keygen seed.
    public static func deriveSeed(mnemonic: String, path: String) throws -> Data {
        let segments = try hardenedSegments(path)
        var node = hmacSHA512(key: Data(slip10MasterKey.utf8), data: try bip39Seed(mnemonic))
        for index in segments {
            var data = Data([0]) + node.prefix(32)
            withUnsafeBytes(of: index.bigEndian) { data.append(contentsOf: $0) }
            let next = hmacSHA512(key: node.suffix(32), data: data)
            data.resetBytes(in: 0..<data.count)
            node.resetBytes(in: 0..<node.count)
            node = next
        }
        defer { node.resetBytes(in: 0..<node.count) }
        return Data(node.prefix(32))
    }

    private static func hardenedSegments(_ path: String) throws -> [UInt32] {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count > 1, parts.first == "m" else { throw MLDSA65Error.invalidDerivationPath }
        return try parts.dropFirst().map { part in
            guard part.hasSuffix("'"), let value = UInt32(part.dropLast()), value < 0x8000_0000,
                  String(value) == part.dropLast() else { throw MLDSA65Error.invalidDerivationPath }
            return value | 0x8000_0000
        }
    }

    private static func hmacSHA512(key: Data, data: Data) -> Data {
        Data(CryptoKit.HMAC<CryptoKit.SHA512>.authenticationCode(for: data, using: CryptoKit.SymmetricKey(data: key)))
    }

    /// BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic"), as the Ed25519 derivation uses.
    private static func bip39Seed(_ mnemonic: String) throws -> Data {
        let words = (mnemonic as NSString).decomposedStringWithCompatibilityMapping
        let salt = ("mnemonic" as NSString).decomposedStringWithCompatibilityMapping
        let seed = try PKCS5.PBKDF2(
            password: Array(words.utf8),
            salt: Array(salt.utf8),
            iterations: 2048,
            keyLength: 64,
            variant: .sha2(.sha512)
        ).calculate()
        return Data(seed)
    }
}
