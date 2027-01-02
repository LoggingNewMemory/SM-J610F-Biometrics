use std::mem::size_of;
use std::ptr;

use super::software::SoftwareCrypto;
use super::{CryptoProvider, AES256_KEY_LEN, AES_GCM_NONCE_LEN};
use crate::error::{KanaError, Result};

const AF_ALG: libc::c_int = 38;
const SOL_ALG: libc::c_int = 279;
const ALG_SET_KEY: libc::c_int = 1;

/// Kernel-backed provider.
///
/// SHA-256 and HMAC-SHA256 go through the Linux kernel crypto API via
/// `AF_ALG` sockets (`sha256`, `hmac(sha256)`). If the running kernel lacks
/// the user crypto API (VaniCho currently ships with CONFIG_CRYPTO_USER off),
/// each call transparently falls back to [`SoftwareCrypto`]. RNG is the
/// kernel `getrandom(2)` source. AES-GCM currently stays in-process because
/// this kernel tree has no `algif_aead`; it can be moved to the kernel later
/// without changing any caller.
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelCrypto {
    fallback: SoftwareCrypto,
}

impl KernelCrypto {
    pub fn new() -> Self {
        Self {
            fallback: SoftwareCrypto::new(),
        }
    }

    /// True when the kernel accepted an AF_ALG `sha256` socket probe.
    pub fn is_af_alg_live(&self) -> bool {
        af_alg_digest("sha256", None, b"probe").is_ok()
    }
}

impl CryptoProvider for KernelCrypto {
    fn fill_random(&self, out: &mut [u8]) -> Result<()> {
        self.fallback.fill_random(out)
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32]> {
        match af_alg_digest("sha256", None, data) {
            Ok(digest) => Ok(digest),
            Err(_) => self.fallback.sha256(data),
        }
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
        match af_alg_digest("hmac(sha256)", Some(key), data) {
            Ok(digest) => Ok(digest),
            Err(_) => self.fallback.hmac_sha256(key, data),
        }
    }

    fn aes256_gcm_seal(
        &self,
        key: &[u8; AES256_KEY_LEN],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.fallback.aes256_gcm_seal(key, nonce, aad, plaintext)
    }

    fn aes256_gcm_open(
        &self,
        key: &[u8; AES256_KEY_LEN],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        self.fallback.aes256_gcm_open(key, nonce, aad, ciphertext)
    }

    fn aes_gcm_seal(
        &self,
        key: &[u8],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.fallback.aes_gcm_seal(key, nonce, aad, plaintext)
    }

    fn aes_gcm_open(
        &self,
        key: &[u8],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        self.fallback.aes_gcm_open(key, nonce, aad, ciphertext)
    }

    fn aes_cbc_pkcs7_encrypt(
        &self,
        key: &[u8],
        iv: &[u8; 16],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.fallback.aes_cbc_pkcs7_encrypt(key, iv, plaintext)
    }

    fn aes_cbc_pkcs7_decrypt(
        &self,
        key: &[u8],
        iv: &[u8; 16],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        self.fallback.aes_cbc_pkcs7_decrypt(key, iv, ciphertext)
    }
}

struct Fd(libc::c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn af_alg_digest(alg_name: &str, key: Option<&[u8]>, data: &[u8]) -> Result<[u8; 32]> {
    if alg_name.len() >= 64 {
        return Err(KanaError::InvalidInput("AF_ALG name too long"));
    }

    let sock = unsafe { libc::socket(AF_ALG, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(af_alg_err("socket"));
    }
    let sock = Fd(sock);

    let mut addr: libc::sockaddr_alg = unsafe { std::mem::zeroed() };
    addr.salg_family = AF_ALG as libc::sa_family_t;
    addr.salg_type[..4].copy_from_slice(b"hash");
    addr.salg_name[..alg_name.len()].copy_from_slice(alg_name.as_bytes());

    let bind_rc = unsafe {
        libc::bind(
            sock.0,
            &addr as *const libc::sockaddr_alg as *const libc::sockaddr,
            size_of::<libc::sockaddr_alg>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        return Err(af_alg_err("bind"));
    }

    if let Some(key) = key {
        let rc = unsafe {
            libc::setsockopt(
                sock.0,
                SOL_ALG,
                ALG_SET_KEY,
                key.as_ptr() as *const libc::c_void,
                key.len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(af_alg_err("setsockopt ALG_SET_KEY"));
        }
    }

    let op = unsafe { libc::accept(sock.0, ptr::null_mut(), ptr::null_mut()) };
    if op < 0 {
        return Err(af_alg_err("accept"));
    }
    let op = Fd(op);

    write_all(op.0, data)?;

    let mut out = [0u8; 32];
    let mut filled = 0;
    while filled < out.len() {
        let n = unsafe {
            libc::read(
                op.0,
                out[filled..].as_mut_ptr() as *mut libc::c_void,
                out.len() - filled,
            )
        };
        if n < 0 {
            return Err(af_alg_err("read"));
        }
        if n == 0 {
            return Err(KanaError::Crypto("AF_ALG returned short digest".into()));
        }
        filled += n as usize;
    }
    Ok(out)
}

fn write_all(fd: libc::c_int, data: &[u8]) -> Result<()> {
    let mut written = 0;
    while written < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            )
        };
        if n < 0 {
            return Err(af_alg_err("write"));
        }
        if n == 0 {
            return Err(KanaError::Crypto("AF_ALG write made no progress".into()));
        }
        written += n as usize;
    }
    Ok(())
}

fn af_alg_err(op: &str) -> KanaError {
    let err = std::io::Error::last_os_error();
    KanaError::Crypto(format!("AF_ALG {op} failed: {err}"))
}
