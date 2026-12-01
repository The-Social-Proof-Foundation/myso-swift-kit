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
