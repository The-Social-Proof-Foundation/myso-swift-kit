//
//  SocialAccount.swift
//  MySoKit
//
//  Copyright (c) 2026 The Social Proof Foundation, LLC.
//  SPDX-License-Identifier: Apache-2.0
//

import Foundation
import BigInt

/// A Google/Apple account: the 1-of-2 multisig {zkLogin member, phrase member}, weights 1,
/// threshold 1. Member order is part of the address, so it is fixed here: zkLogin first.
///
/// The phrase member is ML-DSA-65 for new accounts (`m/94'/6976'/0'/0'/0'`), so the account keeps
/// authorizing once the network requires post-quantum authorization. Accounts created before
/// ML-DSA-65 have an Ed25519 phrase member (`m/44'/6976'/0'/0'/0'`); the key length says which.
public enum SocialAccount {
    public static let zkLoginMemberIndex = 0
    public static let phraseMemberIndex = 1

    /// Build the social account public key. Every platform must produce the same address.
    public static func publicKey(iss: String, addressSeed: BigInt, phrasePublicKey: Data) throws -> MultiSigPublicKey {
        let identifier = try zkLoginPublicIdentifier(addressSeed: addressSeed, iss: iss)
        return try MultiSigPublicKey(
            members: [
                MultiSigMember(key: .zkLogin(identifier.key), weight: 1),
                MultiSigMember(key: try phraseMemberKey(phrasePublicKey), weight: 1),
            ],
            threshold: 1
        )
    }

    public static func publicKey(iss: String, addressSeed: String, phrasePublicKey: Data) throws -> MultiSigPublicKey {
        guard let seed = BigInt(addressSeed, radix: 10) else { throw AccountError.invalidData }
        return try publicKey(iss: iss, addressSeed: seed, phrasePublicKey: phrasePublicKey)
    }

    /// The phrase member for raw key bytes: 1952 bytes is ML-DSA-65, 32 bytes is Ed25519 (older accounts).
    public static func phraseMemberKey(_ phrasePublicKey: Data) throws -> MultiSigMemberKey {
        switch phrasePublicKey.count {
        case MLDSA65PublicKey.length: return .mldsa65(phrasePublicKey)
        case 32: return .ed25519(phrasePublicKey)
        default: throw MultiSigError.invalidPublicKey("phrase key must be ML-DSA-65 (1952 bytes) or Ed25519 (32 bytes)")
        }
    }

    /// True when `publicKey` has the social account shape (ML-DSA-65 or, for older accounts, Ed25519 phrase member).
    public static func isSocialAccount(_ publicKey: MultiSigPublicKey) -> Bool {
        guard publicKey.threshold == 1, publicKey.members.count == 2,
              publicKey.members.allSatisfy({ $0.weight == 1 }) else { return false }
        guard case .zkLogin = publicKey.members[zkLoginMemberIndex].key else { return false }
        switch publicKey.members[phraseMemberIndex].key {
        case .mldsa65, .ed25519: return true
        case .zkLogin: return false
        }
    }

    /// Whether the network requires post-quantum authorization (`require_pq_authorization`).
    /// It only changes at an epoch boundary, so callers can cache it for the epoch.
    public static func requirePqAuthorization(provider: MySoProvider) async throws -> Bool {
        try await provider.getProtocolConfig().featureFlags["require_pq_authorization"] == true
    }
}

/// The phrase member key that signs for a social account.
public enum SocialAccountPhraseKey {
    case mldsa65(MLDSA65Keypair)
    /// Accounts created before ML-DSA-65.
    case ed25519(Account)

    /// Ed25519 path of accounts created before ML-DSA-65 (also the private-keys path in the apps).
    public static let legacyDerivationPath = "m/44'/6976'/0'/0'/0'"

    /// Derive the phrase key from a (validated, normalized) mnemonic: ML-DSA-65 at
    /// `m/94'/6976'/0'/0'/0'`, or Ed25519 at `m/44'/6976'/0'/0'/0'` for an older account.
    public static func derive(mnemonic: String, legacy: Bool = false) throws -> SocialAccountPhraseKey {
        legacy ? .ed25519(try Account(mnemonic, accountType: .ed25519)) : .mldsa65(try MLDSA65Keypair(mnemonic: mnemonic))
    }

    public var isPostQuantum: Bool {
        if case .mldsa65 = self { return true }
        return false
    }

    /// Raw public key bytes: 1952 (ML-DSA-65) or 32 (Ed25519).
    public func rawPublicKey() throws -> Data {
        try memberKey().bytes
    }

    /// The key's own address (a phrase account).
    public func toMySoAddress() throws -> String {
        switch self {
        case .mldsa65(let keypair): return try keypair.toMySoAddress()
        case .ed25519(let account): return try account.publicKey.toMySoAddress()
        }
    }

    /// SimpleSignature (base64 `flag || sig || pk`) over the raw UTF-8 `message`, as the salt
    /// service verifies account and vault messages (no intent).
    public func simpleSignature(utf8 message: String) throws -> String {
        switch self {
        case .mldsa65(let keypair): return try keypair.simpleSignature(utf8: message)
        case .ed25519(let account): return try account.toSerializedSignature(try account.sign(Data(message.utf8)))
        }
    }

    func memberKey() throws -> MultiSigMemberKey {
        switch self {
        case .mldsa65(let keypair):
            return .mldsa65(keypair.publicKey.rawRepresentation)
        case .ed25519(let account):
            guard account.accountType == .ed25519,
                  let raw = Data(base64Encoded: account.publicKey.base64()) else { throw AccountError.invalidPublicKey }
            return .ed25519(raw)
        }
    }

    func sign(_ bytes: [UInt8], transaction: Bool) throws -> MultiSigMemberSignature {
        switch self {
        case .mldsa65(let keypair):
            return .mldsa65(transaction ? try keypair.signTransaction(bytes) : try keypair.signPersonalMessage(bytes))
        case .ed25519(let account):
            let signature = transaction ? try account.signTransactionBlock(bytes) : try account.signPersonalMessage(bytes)
            return .ed25519(try signature.data())
        }
    }
}

/// Signs as a social account with one member: the phrase key whenever it is unlocked on this
/// device, otherwise the zkLogin member (proof + ephemeral key). With `requirePq` (the network
/// requires post-quantum authorization) only an ML-DSA-65 phrase key signs: there is no zkLogin
/// fallback, and the signer can't be built without it (`MultiSigError.postQuantumRequired`), so the
/// app asks to unlock the phrase instead.
public struct SocialAccountSigner {
    public enum Member: Equatable {
        case phrase
        case zkLogin
    }

    public let publicKey: MultiSigPublicKey
    public let address: String
    private let phrase: SocialAccountPhraseKey?
    private let zkLogin: ZkLoginSigner?

    public init(
        publicKey: MultiSigPublicKey,
        phraseKey: SocialAccountPhraseKey?,
        zkLogin: ZkLoginSigner? = nil,
        requirePq: Bool = false
    ) throws {
        if requirePq {
            guard phraseKey?.isPostQuantum == true else { throw MultiSigError.postQuantumRequired }
        } else {
            guard phraseKey != nil || zkLogin != nil else {
                throw MultiSigError.invalidSignature("SocialAccountSigner needs the phrase key or a zkLogin member")
            }
        }
        if let phraseKey {
            guard publicKey.index(of: try phraseKey.memberKey()) != nil else { throw MultiSigError.notAMember }
        }
        let zkLogin = requirePq ? nil : zkLogin
        if let zkLogin {
            guard publicKey.index(of: .zkLogin(try zkLogin.getPublicKey().key)) != nil else {
                throw MultiSigError.notAMember
            }
        }
        self.publicKey = publicKey
        self.address = try publicKey.toMySoAddress()
        self.phrase = phraseKey
        self.zkLogin = zkLogin
    }

    /// Older accounts: an Ed25519 phrase key.
    public init(publicKey: MultiSigPublicKey, phrase: Account? = nil, zkLogin: ZkLoginSigner? = nil, requirePq: Bool = false) throws {
        try self.init(publicKey: publicKey, phraseKey: phrase.map { .ed25519($0) }, zkLogin: zkLogin, requirePq: requirePq)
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
            index = try memberIndex(try phrase.memberKey())
            member = try phrase.sign(bytes, transaction: transaction)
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
