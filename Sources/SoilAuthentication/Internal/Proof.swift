import Foundation
import Soil
import SoilSecurity

/// The size of the random nonces in handshakes
let nonceSize = 32

/**
 The data covered by a proof (a signature or authentication code).

 The values are combined with the canonical encoding, so that they can't be shifted between each other.
 - Parameter label: The purpose of the proof, so that it can't be used for other purposes
 - Parameter values: The values bound to the proof, e.g. the identities and nonces of both sides
 */
func proofData(_ label: String, _ values: Value...) -> Data {
    var data = Data()
    CanonicalEncoding.append(.list([.string(label)] + values), to: &data)
    return data
}
