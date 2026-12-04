//! Cryptographically secure random byte generation.

use crate::error::{CryptoError, CryptoResult};

/// Fill a buffer using the platform's secure random source.
pub fn fill_random(buffer: &mut [u8]) -> CryptoResult<()> {
    getrandom::fill(buffer).map_err(|_| CryptoError::RandomGenerationFailed)
}

/// Generate a fixed-size array of secure random bytes.
pub fn random_bytes<const N: usize>() -> CryptoResult<[u8; N]> {
    let mut buffer = [0u8; N];

    fill_random(&mut buffer)?;

    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_random_bytes() -> CryptoResult<()> {
        let bytes = random_bytes::<32>()?;

        assert_eq!(bytes.len(), 32);

        Ok(())
    }

    #[test]
    fn generates_independent_values() -> CryptoResult<()> {
        let first = random_bytes::<32>()?;
        let second = random_bytes::<32>()?;

        assert_ne!(first, second);

        Ok(())
    }

    #[test]
    fn fills_existing_buffer() -> CryptoResult<()> {
        let mut buffer = [0u8; 32];

        fill_random(&mut buffer)?;

        assert_ne!(buffer, [0u8; 32]);

        Ok(())
    }

    #[test]
    fn supports_empty_buffer() -> CryptoResult<()> {
        fill_random(&mut [])
    }
}
