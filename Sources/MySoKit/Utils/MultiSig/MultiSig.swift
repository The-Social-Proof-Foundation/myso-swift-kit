//
//  MultiSig.swift
//  MySoKit
//
//  Copyright (c) 2026 The Social Proof Foundation, LLC.
//  SPDX-License-Identifier: Apache-2.0
//

import Foundation
import Blake2

/// A multisig member key. Social accounts use Ed25519 (the phrase key) and zkLogin members only.
public enum MultiSigMemberKey: Equatable, Hashable {
    /// Raw 32-byte Ed25519 public key.
    case ed25519(Data)
    /// zkLogin public identifier: `iss length || iss || 32-byte address seed`.
    case zkLogin(Data)

    /// MySo signature scheme flag.
    public var flag: UInt8 {
        switch self {
        case .ed25519: return 0x00
        case .zkLogin: return 0x05
        }
    }

    public var bytes: Data {
        switch self {
        case .ed25519(let data), .zkLogin(let data): return data
        }
    }

    /// BCS enum variant index in `PublicKey` (ED25519, Secp256k1, Secp256r1, ZkLogin, Passkey).
    fileprivate var bcsVariant: UInt8 {
        switch self {
        case .ed25519: return 0
        case .zkLogin: return 3
        }
    }
}

public struct MultiSigMember: Equatable, Hashable {
    public let key: MultiSigMemberKey
    public let weight: UInt8

    public init(key: MultiSigMemberKey, weight: UInt8) {
        self.key = key
        self.weight = weight
    }
}

public enum MultiSigError: Error, Equatable {
    case invalidPublicKey(String)
    case invalidSignature(String)
    case notAMember
}

/// MySo multisig public key (`MultiSigPublicKey`). Its address is
/// `BLAKE2b-256(0x03 || threshold u16 LE || per member: flag || key bytes || weight u8)`.
public struct MultiSigPublicKey: Equatable, Hashable {
    public static let flag: UInt8 = 0x03
    public static let maxMembers = 10

    public let members: [MultiSigMember]
    public let threshold: UInt16

    public init(members: [MultiSigMember], threshold: UInt16) throws {
        guard !members.isEmpty, members.count <= Self.maxMembers else {
            throw MultiSigError.invalidPublicKey("a multisig needs 1-\(Self.maxMembers) members")
        }
        guard threshold > 0 else { throw MultiSigError.invalidPublicKey("threshold must be positive") }
        guard members.allSatisfy({ $0.weight > 0 }) else {
            throw MultiSigError.invalidPublicKey("member weights must be positive")
        }
        guard members.reduce(0, { $0 + Int($1.weight) }) >= Int(threshold) else {
            throw MultiSigError.invalidPublicKey("unreachable threshold")
        }
        guard Set(members.map(\.key)).count == members.count else {
            throw MultiSigError.invalidPublicKey("duplicate member")
        }
        for member in members {
            if case .ed25519(let key) = member.key, key.count != 32 {
                throw MultiSigError.invalidPublicKey("Ed25519 member key must be 32 bytes")
            }
        }
        self.members = members
        self.threshold = threshold
    }

    /// BCS of `MultiSigPublicKey { pk_map: vector<(PublicKey, u8)>, threshold: u16 }`.
    public func bcsBytes() -> Data {
        var out = Data()
        out.append(contentsOf: uleb128(members.count))
        for member in members {
            out.append(member.key.bcsVariant)
            switch member.key {
            case .ed25519(let key):
                out.append(key)
            case .zkLogin(let identifier):
                out.append(contentsOf: uleb128(identifier.count))
                out.append(identifier)
            }
            out.append(member.weight)
        }
        out.append(contentsOf: [UInt8(threshold & 0xff), UInt8(threshold >> 8)])
        return out
    }

    /// Parse BCS bytes (see `bcsBytes()`).
    public init(bcs: Data) throws {
        var reader = ByteReader(Data(bcs))
        let count = try reader.uleb128()
        var members: [MultiSigMember] = []
        for _ in 0..<count {
            let variant = try reader.byte()
            let key: MultiSigMemberKey
            switch variant {
            case 0: key = .ed25519(try reader.bytes(32))
            case 3: key = .zkLogin(try reader.bytes(try reader.uleb128()))
            default: throw MultiSigError.invalidPublicKey("unsupported member scheme \(variant)")
            }
            members.append(MultiSigMember(key: key, weight: try reader.byte()))
        }
        let low = try reader.byte()
        let high = try reader.byte()
        guard reader.isAtEnd else { throw MultiSigError.invalidPublicKey("trailing bytes") }
        try self.init(members: members, threshold: UInt16(low) | (UInt16(high) << 8))
    }

    public func toMySoAddress() throws -> String {
        var data = Data([Self.flag, UInt8(threshold & 0xff), UInt8(threshold >> 8)])
        for member in members {
            data.append(member.key.flag)
            data.append(member.key.bytes)
            data.append(member.weight)
        }
        let digest = try Blake2b.hash(size: 32, data: data)
        return try Inputs.normalizeMySoAddress(value: digest.hexEncodedString())
    }

    public func index(of key: MultiSigMemberKey) -> Int? {
        members.firstIndex { $0.key == key }
    }
}

/// One member's compressed signature inside a multisig.
public enum MultiSigMemberSignature: Equatable {
    /// Raw 64-byte Ed25519 signature.
    case ed25519(Data)
    /// Serialized zkLogin signature, flag `05` included.
    case zkLogin(Data)

    fileprivate var bcsVariant: UInt8 {
        switch self {
        case .ed25519: return 0
        case .zkLogin: return 3
        }
    }
}

/// A serialized MySo multisig signature: `0x03 || BCS(MultiSig { sigs, bitmap: u16, multisig_pk })`.
public struct MultiSigSignature: Equatable {
    /// Signatures in member order.
    public let signatures: [MultiSigMemberSignature]
    public let bitmap: UInt16
    public let publicKey: MultiSigPublicKey

    /// Member indices that signed, in signature order.
    public var signerIndices: [Int] {
        (0..<MultiSigPublicKey.maxMembers).filter { bitmap & (1 << $0) != 0 }
    }

    /// Combine member signatures, each tagged with its member index.
    public init(publicKey: MultiSigPublicKey, signatures: [(index: Int, signature: MultiSigMemberSignature)]) throws {
        let sorted = signatures.sorted { $0.index < $1.index }
        var bitmap: UInt16 = 0
        for entry in sorted {
            guard entry.index < publicKey.members.count else { throw MultiSigError.notAMember }
            guard bitmap & (1 << entry.index) == 0 else {
                throw MultiSigError.invalidSignature("duplicate member signature")
            }
            switch (publicKey.members[entry.index].key, entry.signature) {
            case (.ed25519, .ed25519(let sig)) where sig.count == 64: break
            case (.zkLogin, .zkLogin(let sig)) where sig.first == 0x05: break
            default: throw MultiSigError.invalidSignature("signature scheme doesn't match member \(entry.index)")
            }
            bitmap |= 1 << entry.index
        }
        self.signatures = sorted.map(\.signature)
        self.bitmap = bitmap
        self.publicKey = publicKey
    }

    /// Parse a serialized multisig (flag `03` first).
    public init(serialized: Data) throws {
        guard serialized.first == MultiSigPublicKey.flag else {
            throw MultiSigError.invalidSignature("not a multisig signature")
        }
        var reader = ByteReader(Data(serialized.dropFirst()))
        let count = try reader.uleb128()
        var signatures: [MultiSigMemberSignature] = []
        for _ in 0..<count {
            switch try reader.byte() {
            case 0: signatures.append(.ed25519(try reader.bytes(64)))
            case 3: signatures.append(.zkLogin(try reader.bytes(try reader.uleb128())))
            case let other: throw MultiSigError.invalidSignature("unsupported member signature \(other)")
            }
        }
        let low = try reader.byte()
        let high = try reader.byte()
        let bitmap = UInt16(low) | (UInt16(high) << 8)
        let pkBytes = reader.remaining()
        let publicKey = try MultiSigPublicKey(bcs: pkBytes)
        let indices = (0..<MultiSigPublicKey.maxMembers).filter { bitmap & (1 << $0) != 0 }
        guard indices.count == signatures.count else {
            throw MultiSigError.invalidSignature("bitmap doesn't match the signature count")
        }
        try self.init(publicKey: publicKey, signatures: Array(zip(indices, signatures)).map { ($0.0, $0.1) })
    }

    public func serialized() -> Data {
        var out = Data([MultiSigPublicKey.flag])
        out.append(contentsOf: uleb128(signatures.count))
        for signature in signatures {
            out.append(signature.bcsVariant)
            switch signature {
            case .ed25519(let sig):
                out.append(sig)
            case .zkLogin(let sig):
                out.append(contentsOf: uleb128(sig.count))
                out.append(sig)
            }
        }
        out.append(contentsOf: [UInt8(bitmap & 0xff), UInt8(bitmap >> 8)])
        out.append(publicKey.bcsBytes())
        return out
    }

    public func base64() -> String {
        serialized().base64EncodedString()
    }

    /// Local check for Ed25519 members: the multisig key must hash to `address` and every member
    /// signature must be a valid Ed25519 personal-message signature meeting the threshold.
    /// Returns `nil` when a zkLogin member signed; check that through GraphQL `verifySignature`.
    public func verifyEd25519PersonalMessage(_ message: [UInt8], address: String) throws -> Bool? {
        guard try publicKey.toMySoAddress() == Inputs.normalizeMySoAddress(value: address) else { return false }
        var weight = 0
        for (index, signature) in zip(signerIndices, signatures) {
            let member = publicKey.members[index]
            switch (member.key, signature) {
            case (.ed25519(let key), .ed25519(let sig)):
                let pk = try ED25519PublicKey(data: key)
                guard try pk.verifyPersonalMessage(message, Signature(signature: sig, publickey: key)) else {
                    return false
                }
                weight += Int(member.weight)
            case (.zkLogin, .zkLogin):
                return nil
            default:
                return false
            }
        }
        return weight >= Int(publicKey.threshold)
    }
}

private func uleb128(_ value: Int) -> [UInt8] {
    var value = value
    var out: [UInt8] = []
    repeat {
        var byte = UInt8(value & 0x7f)
        value >>= 7
        if value != 0 { byte |= 0x80 }
        out.append(byte)
    } while value != 0
    return out
}

private struct ByteReader {
    private let data: Data
    private var offset: Int

    init(_ data: Data) {
        self.data = data
        self.offset = data.startIndex
    }

    var isAtEnd: Bool { offset == data.endIndex }

    mutating func byte() throws -> UInt8 {
        guard offset < data.endIndex else { throw MultiSigError.invalidSignature("unexpected end of bytes") }
        defer { offset += 1 }
        return data[offset]
    }

    mutating func bytes(_ count: Int) throws -> Data {
        guard count >= 0, data.endIndex - offset >= count else {
            throw MultiSigError.invalidSignature("unexpected end of bytes")
        }
        defer { offset += count }
        return data.subdata(in: offset..<(offset + count))
    }

    mutating func uleb128() throws -> Int {
        var result = 0
        var shift = 0
        while true {
            let byte = try self.byte()
            result |= Int(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return result }
            shift += 7
            guard shift < 35 else { throw MultiSigError.invalidSignature("bad length") }
        }
    }

    mutating func remaining() -> Data {
        defer { offset = data.endIndex }
        return data.subdata(in: offset..<data.endIndex)
    }
}
