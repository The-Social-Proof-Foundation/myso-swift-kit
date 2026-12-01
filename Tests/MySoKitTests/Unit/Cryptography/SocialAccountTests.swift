//
//  SocialAccountTests.swift
//  MySoKit
//
//  Copyright (c) 2026 The Social Proof Foundation, LLC.
//  SPDX-License-Identifier: Apache-2.0
//

import Foundation
import XCTest
@testable import MySoKit

/// Vectors shared with myso-ts-sdks `packages/myso/test/unit/multisig/social-account-vectors.json`
/// and the relayer's `auth::multisig` tests. Every platform must produce these exact values.
final class SocialAccountTests: XCTestCase {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    let phrasePublicKeyHex = "656bc488c55e1264da1112f803da8e0a8f3b9988a9fdaa0c6fde7f5caa811c35"
    let phraseAddress = "0xf88207df089355ea71e04f6f6fb0b8c7ca7c21c8fc1c29562a75ac23db1186c3"
    let googleSeed = "13322897930163218532266430409510394316985274769125667290600321564259466511711"
    let googleAddress = "0xb29a3a15f189ee65ac7d500827338e7191247762da96c9d8411f735c3fb8ebbc"
    let googlePublicKeyHex = "02033c1b68747470733a2f2f6163636f756e74732e676f6f676c652e636f6d1d747e3579b5351c1861c5577041701c9583ad29d2d7826b4ed499020896855f0100656bc488c55e1264da1112f803da8e0a8f3b9988a9fdaa0c6fde7f5caa811c35010100"
    let appleAddress = "0xb42e2bf9b8b1a4513f5994e741be0f322c113a809e564aac920c0ebd91310e73"

    private func phrase() throws -> Account {
        try Account(mnemonic, accountType: .ed25519)
    }

    private func rawKey(_ account: Account) -> Data {
        Data(base64Encoded: account.publicKey.base64())!
    }

    func testPhraseKeyMatchesVector() throws {
        let account = try phrase()
        XCTAssertEqual(rawKey(account).hexEncodedString(), phrasePublicKeyHex)
        XCTAssertEqual(try account.publicKey.toMySoAddress(), phraseAddress)
    }

    func testSocialAccountAddressesMatchVectors() throws {
        let key = rawKey(try phrase())
        let google = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: key)
        XCTAssertEqual(try google.toMySoAddress(), googleAddress)
        XCTAssertEqual(google.bcsBytes().hexEncodedString(), googlePublicKeyHex)
        XCTAssertTrue(SocialAccount.isSocialAccount(google))

        let apple = try SocialAccount.publicKey(iss: "https://appleid.apple.com", addressSeed: "1", phrasePublicKey: key)
        XCTAssertEqual(try apple.toMySoAddress(), appleAddress)
    }

    func testBcsRoundTrip() throws {
        let key = rawKey(try phrase())
        let google = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: key)
        XCTAssertEqual(try MultiSigPublicKey(bcs: google.bcsBytes()), google)
    }

    func testMemberOrderIsPartOfTheAddress() throws {
        let key = rawKey(try phrase())
        let google = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: key)
        let swapped = try MultiSigPublicKey(members: google.members.reversed(), threshold: 1)
        XCTAssertNotEqual(try swapped.toMySoAddress(), googleAddress)
        XCTAssertFalse(SocialAccount.isSocialAccount(swapped))
    }

    func testPhraseMemberSignsAndVerifiesLocally() throws {
        let account = try phrase()
        let publicKey = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: rawKey(account))
        let signer = try SocialAccountSigner(publicKey: publicKey, phrase: account)
        XCTAssertEqual(signer.signingMember, .phrase)
        XCTAssertEqual(signer.address, googleAddress)

        let message = Array("hello".utf8)
        let serialized = try signer.signPersonalMessage(message)
        let parsed = try MultiSigSignature(serialized: Data(base64Encoded: serialized)!)
        XCTAssertEqual(parsed.publicKey, publicKey)
        XCTAssertEqual(parsed.signerIndices, [SocialAccount.phraseMemberIndex])
        XCTAssertEqual(parsed.serialized().base64EncodedString(), serialized)

        XCTAssertEqual(try parsed.verifyEd25519PersonalMessage(message, address: googleAddress), true)
        XCTAssertEqual(try parsed.verifyEd25519PersonalMessage(message, address: phraseAddress), false)
        XCTAssertEqual(try parsed.verifyEd25519PersonalMessage(Array("other".utf8), address: googleAddress), false)
    }

    func testRejectsPhraseKeyThatIsNotAMember() throws {
        let publicKey = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: rawKey(try phrase()))
        XCTAssertThrowsError(try SocialAccountSigner(publicKey: publicKey, phrase: try Account(accountType: .ed25519)))
        XCTAssertThrowsError(try SocialAccountSigner(publicKey: publicKey))
    }

    func testRejectsSchemeMismatch() throws {
        let publicKey = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: rawKey(try phrase()))
        XCTAssertThrowsError(try MultiSigSignature(publicKey: publicKey, signatures: [(SocialAccount.zkLoginMemberIndex, .ed25519(Data(count: 64)))]))
    }

    func testZkLoginMemberSignatureIsNotCheckedLocally() throws {
        let publicKey = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: googleSeed, phrasePublicKey: rawKey(try phrase()))
        let zk = Data([0x05]) + Data(repeating: 1, count: 40)
        let signature = try MultiSigSignature(publicKey: publicKey, signatures: [(SocialAccount.zkLoginMemberIndex, .zkLogin(zk))])
        let parsed = try MultiSigSignature(serialized: signature.serialized())
        XCTAssertEqual(parsed, signature)
        XCTAssertNil(try parsed.verifyEd25519PersonalMessage([1], address: googleAddress))
    }
}

final class SerializedSignerTests: XCTestCase {
    func testSocialAccountSignerIsASerializedSigner() throws {
        let account = try Account("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", accountType: .ed25519)
        let key = Data(base64Encoded: account.publicKey.base64())!
        let publicKey = try SocialAccount.publicKey(iss: "https://accounts.google.com", addressSeed: "1", phrasePublicKey: key)
        let signer: any SerializedSigner = try SocialAccountSigner(publicKey: publicKey, phrase: account)
        XCTAssertEqual(signer.signerAddress, try publicKey.toMySoAddress())
        let sig = try signer.signTransaction([1, 2, 3])
        XCTAssertEqual(Data(base64Encoded: sig)?.first, 0x03)
    }
}
