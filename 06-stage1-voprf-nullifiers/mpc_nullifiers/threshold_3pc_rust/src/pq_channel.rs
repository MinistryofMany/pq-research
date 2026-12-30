use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

/// Post-Quantum authenticated TCP channel (FIPS 203 ML-KEM-768 key exchange + AES-256-GCM framing)
/// with exact serialized byte and message-turn counters.
pub struct PqChannel<S> {
    stream: S,
    send_cipher: Aes256Gcm,
    recv_cipher: Aes256Gcm,
    send_nonce: u64,
    recv_nonce: u64,
    pub shared_secret: [u8; 32],
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub turns: u64,
    last_was_send: bool,
}

fn derive_dir_key(ss: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"threshold-3pc-mlkem768-chan-v1");
    h.update(label);
    h.update(ss);
    h.finalize().into()
}

fn make_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

impl<S: Read + Write> PqChannel<S> {
    /// Initiator side of FIPS 203 ML-KEM-768 handshake: generates `(ek, dk)`, sends `ek`,
    /// receives `ct`, decapsulates `ss`.
    pub fn handshake_initiator(mut stream: S) -> Result<Self, String> {
        let (ek, dk) =
            ml_kem_768::KG::try_keygen().map_err(|e| format!("ML-KEM-768 keygen: {e}"))?;
        let ek_bytes = ek.into_bytes();
        stream.write_all(&ek_bytes).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut ct_bytes = [0u8; ml_kem_768::CT_LEN];
        stream.read_exact(&mut ct_bytes).map_err(|e| e.to_string())?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
            .map_err(|e| format!("ML-KEM-768 ct: {e}"))?;
        let ss = dk
            .try_decaps(&ct)
            .map_err(|e| format!("ML-KEM-768 decaps: {e}"))?
            .into_bytes();

        let send_k = derive_dir_key(&ss, b"init-to-resp");
        let recv_k = derive_dir_key(&ss, b"resp-to-init");
        Ok(Self {
            stream,
            send_cipher: Aes256Gcm::new((&send_k).into()),
            recv_cipher: Aes256Gcm::new((&recv_k).into()),
            send_nonce: 0,
            recv_nonce: 0,
            shared_secret: ss,
            bytes_sent: ek_bytes.len() as u64,
            bytes_recv: ct_bytes.len() as u64,
            turns: 2,
            last_was_send: false,
        })
    }

    /// Responder side of FIPS 203 ML-KEM-768 handshake: receives `ek`, encapsulates `(ss, ct)`,
    /// sends `ct`.
    pub fn handshake_responder(mut stream: S) -> Result<Self, String> {
        let mut ek_bytes = [0u8; ml_kem_768::EK_LEN];
        stream.read_exact(&mut ek_bytes).map_err(|e| e.to_string())?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|e| format!("ML-KEM-768 ek: {e}"))?;
        let (ss, ct) = ek
            .try_encaps()
            .map_err(|e| format!("ML-KEM-768 encaps: {e}"))?;
        let ct_bytes = ct.into_bytes();
        stream.write_all(&ct_bytes).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let ss = ss.into_bytes();

        let send_k = derive_dir_key(&ss, b"resp-to-init");
        let recv_k = derive_dir_key(&ss, b"init-to-resp");
        Ok(Self {
            stream,
            send_cipher: Aes256Gcm::new((&send_k).into()),
            recv_cipher: Aes256Gcm::new((&recv_k).into()),
            send_nonce: 0,
            recv_nonce: 0,
            shared_secret: ss,
            bytes_sent: ct_bytes.len() as u64,
            bytes_recv: ek_bytes.len() as u64,
            turns: 2,
            last_was_send: true,
        })
    }

    pub fn reset_counters(&mut self) {
        self.bytes_sent = 0;
        self.bytes_recv = 0;
        self.turns = 0;
        self.last_was_send = false;
    }

    pub fn send(&mut self, plaintext: &[u8]) -> Result<(), String> {
        let nonce_bytes = make_nonce(self.send_nonce);
        self.send_nonce += 1;
        let ct = self
            .send_cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|e| format!("AES-256-GCM encrypt: {e}"))?;
        let len = (ct.len() as u32).to_le_bytes();
        self.stream.write_all(&len).map_err(|e| e.to_string())?;
        self.stream.write_all(&ct).map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())?;
        self.bytes_sent += 4 + ct.len() as u64;
        if !self.last_was_send {
            self.turns += 1;
            self.last_was_send = true;
        }
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|e| e.to_string())?;
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut ct = vec![0u8; len];
        self.stream.read_exact(&mut ct).map_err(|e| e.to_string())?;
        self.bytes_recv += 4 + len as u64;
        if self.last_was_send {
            self.turns += 1;
            self.last_was_send = false;
        }
        let nonce_bytes = make_nonce(self.recv_nonce);
        self.recv_nonce += 1;
        self.recv_cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_slice())
            .map_err(|e| format!("AES-256-GCM decrypt/auth failed: {e}"))
    }
}
