//! Base64 encoding and bounded decoding of binary data.

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::error::{CryptoError, CryptoResult};

/// Encode binary data using standard padded Base64.
pub fn encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decode Base64 while enforcing a maximum decoded size.
pub fn decode(encoded: &str, max_decoded_size: usize) -> CryptoResult<Vec<u8>> {
    let max_encoded_size = max_decoded_size
        .div_ceil(3)
        .checked_mul(4)
        .ok_or(CryptoError::EncodingSizeLimitExceeded)?;

    if encoded.len() > max_encoded_size {
        return Err(CryptoError::EncodingSizeLimitExceeded);
    }

    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| CryptoError::InvalidEncoding)?;

    if decoded.len() > max_decoded_size {
        return Err(CryptoError::EncodingSizeLimitExceeded);
    }

    // Require a canonical Base64 representation.
    if STANDARD.encode(&decoded) != encoded {
        return Err(CryptoError::InvalidEncoding);
    }

    Ok(decoded)
}

/// Decode Base64 into an array of exactly N bytes.
pub fn decode_fixed<const N: usize>(encoded: &str) -> CryptoResult<[u8; N]> {
    let decoded = decode(encoded, N)?;

    decoded
        .try_into()
        .map_err(|_| CryptoError::InvalidDecodedLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes() -> CryptoResult<()> {
        let original = b"Encrypted resource";

        let encoded = encode(original);
        let decoded = decode(&encoded, 1024)?;

        assert_eq!(decoded, original);

        Ok(())
    }

    #[test]
    fn supports_binary_data() -> CryptoResult<()> {
        let original = [0, 1, 127, 128, 255];

        let encoded = encode(&original);
        let decoded = decode(&encoded, original.len())?;

        assert_eq!(decoded, original);

        Ok(())
    }

    #[test]
    fn supports_empty_data() -> CryptoResult<()> {
        assert_eq!(encode(b""), "");
        assert!(decode("", 0)?.is_empty());

        Ok(())
    }

    #[test]
    fn decodes_fixed_size_array() -> CryptoResult<()> {
        let original = [42u8; 12];

        let encoded = encode(&original);
        let decoded = decode_fixed::<12>(&encoded)?;

        assert_eq!(decoded, original);

        Ok(())
    }

    #[test]
    fn rejects_invalid_encoding() {
        assert!(matches!(
            decode("not-valid-base64!", 1024),
            Err(CryptoError::InvalidEncoding)
        ));
    }

    #[test]
    fn rejects_oversized_encoded_input() {
        let encoded = encode(&[0u8; 100]);

        assert!(matches!(
            decode(&encoded, 12),
            Err(CryptoError::EncodingSizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_oversized_decoded_input() {
        // Both two and three bytes occupy four Base64 characters.
        let encoded = encode(&[0u8; 3]);

        assert!(matches!(
            decode(&encoded, 2),
            Err(CryptoError::EncodingSizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_incorrect_fixed_length() {
        let encoded = encode(&[0u8; 11]);

        assert!(matches!(
            decode_fixed::<12>(&encoded),
            Err(CryptoError::InvalidDecodedLength)
        ));
    }

    #[test]
    fn rejects_noncanonical_encoding() {
        assert!(matches!(
            decode("Zg", 16),
            Err(CryptoError::InvalidEncoding)
        ));
    }

    #[test]
    fn matches_known_base64_encoding() {
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
    }
}
