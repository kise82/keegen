#![no_std]

extern crate alloc;

use alloc::string::String;
use argon2::{Algorithm, Argon2, Error, Params, Version};
use base64ct::{Base64, Encoding as _};
use consts::*;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Keyfile([u8; KEYFILE_LEN]);

pub enum KeyfileError {
    BadLength { expected: usize },
}

impl TryFrom<&[u8]> for Keyfile {
    type Error = KeyfileError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let mut ret = Self([0u8; _]);
        if value.len() == KEYFILE_LEN {
            ret.0.copy_from_slice(value);
            Ok(ret)
        } else {
            Err(Self::Error::BadLength {
                expected: KEYFILE_LEN,
            })
        }
    }
}

impl Keyfile {
    fn pepper(&self) -> &[u8] {
        &self.0[0..32]
    }

    pub fn gen_key<'a>(
        self,
        seed: &str,
        key_buf: &'a mut [u8; LONG_KEY_LEN],
        long: bool,
    ) -> Result<&'a str, Error> {
        let hasher = Argon2::new_with_secret(
            self.pepper(),
            Algorithm::default(),
            Version::default(),
            Params::default(),
        )?;

        let seed: String = seed.trim().split_ascii_whitespace().collect();

        let mut key = Zeroizing::new([0u8; RAW_LONG_KEY_LEN]);

        let mut counter: u64 = if long { 1 << 63 } else { 0 };
        loop {
            hasher.hash_password_into(
                seed.as_bytes(),
                &counter.to_le_bytes(),
                &mut (*key)[..(if long { RAW_LONG_KEY_LEN } else { RAW_KEY_LEN })],
            )?;
            let key = Base64::encode(
                &(*key)[..(if long { RAW_LONG_KEY_LEN } else { RAW_KEY_LEN })],
                key_buf,
            )
            .expect("Base64 lengths should be correctly hardcoded");

            if check_key_format(key) {
                break;
            }

            counter += 1;
        }

        // SAFETY `key_buf` holds a base64-encoded string, therefore valid ASCII
        Ok(unsafe {
            str::from_utf8_unchecked(&key_buf[..(if long { LONG_KEY_LEN } else { KEY_LEN })])
        })
    }
}

pub fn check_key_format(key: &str) -> bool {
    if key.len() != KEY_LEN && key.len() != LONG_KEY_LEN {
        return false;
    }

    let mut upper = false;
    let mut lower = false;
    let mut digits = false;
    let mut plus_count = 0;
    let mut other_count = 0;

    for b in key.bytes() {
        match b {
            b'A'..=b'Z' => upper = true,
            b'a'..=b'z' => lower = true,
            b'0'..=b'9' => digits = true,
            b'+' => plus_count += 1,
            _ => other_count += 1,
        }
    }

    plus_count == 1 && other_count == 0 && upper && lower && digits
}

pub mod consts {
    pub const KEYFILE_LEN: usize = 128;

    pub const RAW_KEY_LEN: usize = 9;
    pub const RAW_LONG_KEY_LEN: usize = 12;

    pub const KEY_LEN: usize = RAW_KEY_LEN.div_ceil(3) * 4;
    pub const LONG_KEY_LEN: usize = RAW_LONG_KEY_LEN.div_ceil(3) * 4;
}
