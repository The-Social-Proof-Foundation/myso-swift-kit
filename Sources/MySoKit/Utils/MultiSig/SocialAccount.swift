//
//  SocialAccount.swift
//  MySoKit
//
//  Copyright (c) 2026 The Social Proof Foundation, LLC.
//  SPDX-License-Identifier: Apache-2.0
//

import Foundation
import BigInt

/// A Google/Apple account: the 1-of-2 multisig {zkLogin member, phrase Ed25519 member}, weights 1,
/// threshold 1. Member order is part of the address, so it is fixed here: zkLogin first.
public enum SocialAccount {
    public static let zkLoginMemberIndex = 0
    public static let phraseMemberIndex = 1

    /// Build the social account public key. Every platform must produce the same address.
    public static func publicKey(iss: String, addressSeed: BigInt, phrasePublicKey: Data) throws -> MultiSigPublicKey {
        let identifier = try zkLoginPublicIdentifier(addressSeed: addressSeed, iss: iss)
        return try MultiSigPublicKey(
            members: [
                MultiSigMember(key: .zkLogin(identifier.key), weight: 1),
                MultiSigMember(key: .ed25519(phrasePublicKey), weight: 1),
            ],
            threshold: 1
        )
    }

    public static func publicKey(iss: String, addressSeed: String, phrasePublicKey: Data) throws -> MultiSigPublicKey {
        guard let seed = BigInt(addressSeed, radix: 10) else { throw AccountError.invalidData }
        return try publicKey(iss: iss, addressSeed: seed, phrasePublicKey: phrasePublicKey)
    }

    /// True when `publicKey` has the social account shape.
    public static func isSocialAccount(_ publicKey: MultiSigPublicKey) -> Bool {
        guard publicKey.threshold == 1, publicKey.members.count == 2,
              publicKey.members.allSatisfy({ $0.weight == 1 }) else { return false }
        if case .zkLogin = publicKey.members[zkLoginMemberIndex].key,
           case .ed25519 = publicKey.members[phraseMemberIndex].key {
            return true
        }
        return false
    }
}

/// Signs as a social account with one member: the phrase key whenever it is unlocked on this
/// device, otherwise the zkLogin member (proof + ephemeral key).
public struct SocialAccountSigner {
    public enum Member: Equatable {
        case phrase
        case zkLogin
    }

    public let publicKey: MultiSigPublicKey
    public let address: String
    private let phrase: Account?
    private let zkLogin: ZkLoginSigner?

    public init(publicKey: MultiSigPublicKey, phrase: Account? = nil, zkLogin: ZkLoginSigner? = nil) throws {
        guard phrase != nil || zkLogin != nil else {
            throw MultiSigError.invalidSignature("SocialAccountSigner needs the phrase key or a zkLogin member")
        }
        if let phrase {
            guard phrase.accountType == .ed25519,
                  publicKey.index(of: .ed25519(try Self.rawPublicKey(phrase))) != nil else {
                throw MultiSigError.notAMember
            }
        }
        if let zkLogin {
            guard publicKey.index(of: .zkLogin(try zkLogin.getPublicKey().key)) != nil else {
                throw MultiSigError.notAMember
            }
        }
        self.publicKey = publicKey
        self.address = try publicKey.toMySoAddress()
        self.phrase = phrase
        self.zkLogin = zkLogin
    }

    public var signingMember: Member { phrase != nil ? .phrase : .zkLogin }

    /// Serialized multisig signature (base64) over `TransactionData` bytes.
    public func signTransaction(_ transactionData: [UInt8]) throws -> String {
        try sign(transactionData, transaction: true)
    }

    /// Serialized multisig signature (base64) over a personal message.
    public func signPersonalMessage(_ message: [UInt8]) throws -> String {
        try sign(message, transaction: false)
    }

    private func sign(_ bytes: [UInt8], transaction: Bool) throws -> String {
        let (index, member): (Int, MultiSigMemberSignature)
        if let phrase {
            let signature = transaction ? try phrase.signTransactionBlock(bytes) : try phrase.signPersonalMessage(bytes)
            index = try memberIndex(.ed25519(try Self.rawPublicKey(phrase)))
            member = .ed25519(try signature.data())
        } else if let zkLogin {
            let serialized = transaction ? try zkLogin.signTransaction(bytes) : try zkLogin.signPersonalMessage(bytes)
            guard let data = Data(base64Encoded: serialized) else {
                throw MultiSigError.invalidSignature("zkLogin signer returned invalid base64")
            }
            index = try memberIndex(.zkLogin(try zkLogin.getPublicKey().key))
            member = .zkLogin(data)
        } else {
            throw MultiSigError.notAMember
        }
        return try MultiSigSignature(publicKey: publicKey, signatures: [(index, member)]).base64()
    }

    private static func rawPublicKey(_ account: Account) throws -> Data {
        guard let raw = Data(base64Encoded: account.publicKey.base64()) else { throw AccountError.invalidPublicKey }
        return raw
    }

    private func memberIndex(_ key: MultiSigMemberKey) throws -> Int {
        guard let index = publicKey.index(of: key) else { throw MultiSigError.notAMember }
        return index
    }

    /// Sign and execute a transaction as the social account.
    public func signAndExecuteTransaction(
        provider: MySoProvider,
        transactionBlock: inout TransactionBlock,
        options: MySoTransactionBlockResponseOptions = .init()
    ) async throws -> MySoTransactionBlockResponse {
        try transactionBlock.setSender(sender: address)
        let bytes = try await transactionBlock.build(provider)
        let signature = try signTransaction([UInt8](bytes))
        let response = try await provider.executeTransactionBlock(
            transactionBlock: [UInt8](bytes),
            signature: signature,
            options: options
        )
        return try await provider.waitForTransaction(tx: response.digest)
    }
}
