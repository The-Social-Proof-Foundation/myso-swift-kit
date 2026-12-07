//
//  SerializedSigner.swift
//  MySoKit
//
//  Copyright (c) 2026 The Social Proof Foundation, LLC.
//  SPDX-License-Identifier: Apache-2.0
//

import Foundation

/// Signs as an address that no single key derives (zkLogin, multisig social accounts) and returns
/// the serialized MySo signature (base64, flag byte first).
public protocol SerializedSigner {
    /// The address the signatures are for.
    var signerAddress: String { get }
    func signTransaction(_ transactionData: [UInt8]) throws -> String
    func signPersonalMessage(_ message: [UInt8]) throws -> String
}

extension ZkLoginSigner: SerializedSigner {
    public var signerAddress: String { getAddress() }
}

extension SocialAccountSigner: SerializedSigner {
    public var signerAddress: String { address }
}

/// A phrase account's own ML-DSA-65 key: the address is the key's own, and signatures are the
/// SimpleSignature `0x07 || signature || public key` (base64).
public struct MLDSA65Signer: SerializedSigner {
    public let keypair: MLDSA65Keypair
    public let signerAddress: String

    public init(_ keypair: MLDSA65Keypair) throws {
        self.keypair = keypair
        self.signerAddress = try keypair.toMySoAddress()
    }

    public func signTransaction(_ transactionData: [UInt8]) throws -> String {
        keypair.serializedSignature(try keypair.signTransaction(transactionData))
    }

    public func signPersonalMessage(_ message: [UInt8]) throws -> String {
        keypair.serializedSignature(try keypair.signPersonalMessage(message))
    }
}
