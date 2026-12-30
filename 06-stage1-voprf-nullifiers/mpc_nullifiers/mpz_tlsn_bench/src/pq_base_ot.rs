use async_trait::async_trait;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use mpz_common::future::{MaybeDone, Sender as OutputSender, new_output};
use mpz_common::{Context, Flush};
use mpz_core::Block;
use mpz_ot::TransferId;
use mpz_ot::ot::{OTReceiver, OTReceiverOutput, OTSender, OTSenderOutput};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serio::{SinkExt, stream::IoStreamExt};
use sha2::{Digest, Sha256};

const Q: u16 = 3329;
const EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
const CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
const NUM_COEFFS: usize = 768;
const T_BYTES: usize = 1152;

#[derive(Debug, thiserror::Error)]
pub enum PqOtError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PQ OT protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct SidMsg([u8; 32]);

#[derive(Debug, Serialize, Deserialize)]
struct ReceiverKeysMsg(Vec<u8>);

#[derive(Debug, Serialize, Deserialize)]
struct SenderPayloadsMsg(Vec<u8>);

fn decode_12(bytes: &[u8]) -> [u16; NUM_COEFFS] {
    let mut out = [0u16; NUM_COEFFS];
    for i in 0..(NUM_COEFFS / 2) {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        out[2 * i] = b0 | ((b1 & 0x0f) << 8);
        out[2 * i + 1] = (b1 >> 4) | (b2 << 4);
    }
    out
}

fn encode_12(coeffs: &[u16; NUM_COEFFS]) -> [u8; T_BYTES] {
    let mut out = [0u8; T_BYTES];
    for i in 0..(NUM_COEFFS / 2) {
        let c0 = coeffs[2 * i];
        let c1 = coeffs[2 * i + 1];
        out[3 * i] = (c0 & 0xff) as u8;
        out[3 * i + 1] = (((c0 >> 8) & 0x0f) | ((c1 & 0x0f) << 4)) as u8;
        out[3 * i + 2] = ((c1 >> 4) & 0xff) as u8;
    }
    out
}

fn expand_target_ek(sid: &[u8; 32], idx: u16) -> [u8; EK_LEN] {
    let mut coeffs = [0u16; NUM_COEFFS];
    let mut filled = 0usize;
    let mut ctr = 0u32;

    while filled < NUM_COEFFS {
        let mut h = Sha256::new();
        h.update(b"mpz-pq-ot-mlkem768-target-v1");
        h.update(sid);
        h.update(idx.to_le_bytes());
        h.update(ctr.to_le_bytes());
        ctr += 1;
        let digest: [u8; 32] = h.finalize().into();

        for chunk in digest[..30].chunks_exact(3) {
            if filled >= NUM_COEFFS {
                break;
            }
            let d0 = (chunk[0] as u16) | (((chunk[1] & 0x0f) as u16) << 8);
            if d0 < Q {
                coeffs[filled] = d0;
                filled += 1;
            }
            if filled >= NUM_COEFFS {
                break;
            }
            let d1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
            if d1 < Q {
                coeffs[filled] = d1;
                filled += 1;
            }
        }
    }

    let mut out = [0u8; EK_LEN];
    out[..T_BYTES].copy_from_slice(&encode_12(&coeffs));
    let mut h_rho = Sha256::new();
    h_rho.update(b"mpz-pq-ot-mlkem768-rho-v1");
    h_rho.update(sid);
    h_rho.update(idx.to_le_bytes());
    out[T_BYTES..].copy_from_slice(&h_rho.finalize());
    out
}

fn ek_sub_mod_q(target: &[u8; EK_LEN], ek: &[u8; EK_LEN]) -> Result<[u8; EK_LEN], PqOtError> {
    let tc = decode_12(&target[..T_BYTES]);
    let ec = decode_12(&ek[..T_BYTES]);
    let mut diff = [0u16; NUM_COEFFS];
    for j in 0..NUM_COEFFS {
        if ec[j] >= Q {
            return Err(PqOtError::Protocol(
                "invalid ML-KEM-768 encapsulation key coefficient >= 3329".into(),
            ));
        }
        diff[j] = (tc[j] + Q - ec[j]) % Q;
    }
    let mut out = [0u8; EK_LEN];
    out[..T_BYTES].copy_from_slice(&encode_12(&diff));
    for j in 0..32 {
        out[T_BYTES + j] = target[T_BYTES + j] ^ ek[T_BYTES + j];
    }
    Ok(out)
}

fn ot_mask(sid: &[u8; 32], idx: u16, branch: u8, ss: &[u8; 32]) -> Block {
    let mut h = Sha256::new();
    h.update(b"mpz-pq-ot-mlkem768-mask-v1");
    h.update(sid);
    h.update(idx.to_le_bytes());
    h.update([branch]);
    h.update(ss);
    let d: [u8; 32] = h.finalize().into();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    Block::from(b)
}

/// Drop-in FIPS 203 ML-KEM-768 Post-Quantum Base OT Sender for `mpz_ot::kos`.
#[derive(Debug, Default)]
pub struct MlKem768OtSender {
    next_id: TransferId,
    queued: Vec<(TransferId, Vec<[Block; 2]>, OutputSender<OTSenderOutput>)>,
}

impl MlKem768OtSender {
    pub fn new() -> Self {
        Self::default()
    }
}

impl OTSender<Block> for MlKem768OtSender {
    type Error = PqOtError;
    type Future = MaybeDone<OTSenderOutput>;

    fn alloc(&mut self, _count: usize) -> Result<(), Self::Error> {
        Ok(())
    }

    fn queue_send_ot(&mut self, msgs: &[[Block; 2]]) -> Result<Self::Future, Self::Error> {
        let id = self.next_id.next();
        let (tx, rx) = new_output();
        self.queued.push((id, msgs.to_vec(), tx));
        Ok(rx)
    }
}

#[async_trait]
impl Flush for MlKem768OtSender {
    type Error = PqOtError;

    fn wants_flush(&self) -> bool {
        !self.queued.is_empty()
    }

    async fn flush(&mut self, ctx: &mut Context) -> Result<(), Self::Error> {
        if self.queued.is_empty() {
            return Ok(());
        }
        let queued = std::mem::take(&mut self.queued);
        let total: usize = queued.iter().map(|(_, m, _)| m.len()).sum();

        let sid: [u8; 32] = rand::rng().random();
        ctx.io_mut().send(SidMsg(sid)).await?;

        let ReceiverKeysMsg(ek0_all) = ctx.io_mut().expect_next().await?;
        if ek0_all.len() != total * EK_LEN {
            return Err(PqOtError::Protocol(format!(
                "expected {} bytes of ML-KEM-768 ek0, got {}",
                total * EK_LEN,
                ek0_all.len()
            )));
        }

        let mut payload = Vec::with_capacity(total * (2 * CT_LEN + 32));
        let mut idx = 0usize;
        for (_, msgs, _) in &queued {
            for &[m0, m1] in msgs {
                let mut ek0_bytes = [0u8; EK_LEN];
                ek0_bytes.copy_from_slice(&ek0_all[idx * EK_LEN..(idx + 1) * EK_LEN]);
                let target = expand_target_ek(&sid, idx as u16);
                let ek1_bytes = ek_sub_mod_q(&target, &ek0_bytes)?;

                let ek0 = ml_kem_768::EncapsKey::try_from_bytes(ek0_bytes)
                    .map_err(|e| PqOtError::Protocol(format!("invalid ek0: {e}")))?;
                let ek1 = ml_kem_768::EncapsKey::try_from_bytes(ek1_bytes)
                    .map_err(|e| PqOtError::Protocol(format!("invalid ek1: {e}")))?;

                let (ss0, ct0) = ek0
                    .try_encaps()
                    .map_err(|e| PqOtError::Protocol(format!("encaps0: {e}")))?;
                let (ss1, ct1) = ek1
                    .try_encaps()
                    .map_err(|e| PqOtError::Protocol(format!("encaps1: {e}")))?;

                let e0 = m0 ^ ot_mask(&sid, idx as u16, 0, &ss0.into_bytes());
                let e1 = m1 ^ ot_mask(&sid, idx as u16, 1, &ss1.into_bytes());

                payload.extend_from_slice(&ct0.into_bytes());
                payload.extend_from_slice(&ct1.into_bytes());
                payload.extend_from_slice(&e0.to_bytes());
                payload.extend_from_slice(&e1.to_bytes());
                idx += 1;
            }
        }

        ctx.io_mut().send(SenderPayloadsMsg(payload)).await?;
        for (id, _, tx) in queued {
            tx.send(OTSenderOutput { id });
        }
        Ok(())
    }
}

/// Drop-in FIPS 203 ML-KEM-768 Post-Quantum Base OT Receiver for `mpz_ot::kos`.
#[derive(Debug, Default)]
pub struct MlKem768OtReceiver {
    next_id: TransferId,
    queued: Vec<(
        TransferId,
        Vec<bool>,
        OutputSender<OTReceiverOutput<Block>>,
    )>,
}

impl MlKem768OtReceiver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl OTReceiver<bool, Block> for MlKem768OtReceiver {
    type Error = PqOtError;
    type Future = MaybeDone<OTReceiverOutput<Block>>;

    fn alloc(&mut self, _count: usize) -> Result<(), Self::Error> {
        Ok(())
    }

    fn queue_recv_ot(&mut self, choices: &[bool]) -> Result<Self::Future, Self::Error> {
        let id = self.next_id.next();
        let (tx, rx) = new_output();
        self.queued.push((id, choices.to_vec(), tx));
        Ok(rx)
    }
}

#[async_trait]
impl Flush for MlKem768OtReceiver {
    type Error = PqOtError;

    fn wants_flush(&self) -> bool {
        !self.queued.is_empty()
    }

    async fn flush(&mut self, ctx: &mut Context) -> Result<(), Self::Error> {
        if self.queued.is_empty() {
            return Ok(());
        }
        let queued = std::mem::take(&mut self.queued);
        let total: usize = queued.iter().map(|(_, c, _)| c.len()).sum();

        let SidMsg(sid) = ctx.io_mut().expect_next().await?;

        let mut dks = Vec::with_capacity(total);
        let mut ek0_all = Vec::with_capacity(total * EK_LEN);
        let mut idx = 0usize;
        for (_, choices, _) in &queued {
            for &b in choices {
                let (ek, dk) = ml_kem_768::KG::try_keygen()
                    .map_err(|e| PqOtError::Protocol(format!("keygen: {e}")))?;
                let ek_bytes = ek.into_bytes();
                let ek0_bytes = if !b {
                    ek_bytes
                } else {
                    let target = expand_target_ek(&sid, idx as u16);
                    ek_sub_mod_q(&target, &ek_bytes)?
                };
                ek0_all.extend_from_slice(&ek0_bytes);
                dks.push(dk);
                idx += 1;
            }
        }

        ctx.io_mut().send(ReceiverKeysMsg(ek0_all)).await?;
        let SenderPayloadsMsg(payload) = ctx.io_mut().expect_next().await?;
        let entry_len = 2 * CT_LEN + 32;
        if payload.len() != total * entry_len {
            return Err(PqOtError::Protocol(format!(
                "expected {} payload bytes, got {}",
                total * entry_len,
                payload.len()
            )));
        }

        let mut idx = 0usize;
        for (id, choices, tx) in queued {
            let mut msgs = Vec::with_capacity(choices.len());
            for &b in &choices {
                let base = idx * entry_len;
                let ct_slice = if !b {
                    &payload[base..base + CT_LEN]
                } else {
                    &payload[base + CT_LEN..base + 2 * CT_LEN]
                };
                let mut ct_bytes = [0u8; CT_LEN];
                ct_bytes.copy_from_slice(ct_slice);
                let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
                    .map_err(|e| PqOtError::Protocol(format!("ct: {e}")))?;
                let ss = dks[idx]
                    .try_decaps(&ct)
                    .map_err(|e| PqOtError::Protocol(format!("decaps: {e}")))?;
                let mask = ot_mask(&sid, idx as u16, u8::from(b), &ss.into_bytes());

                let enc_off = base + 2 * CT_LEN + if !b { 0 } else { 16 };
                let mut enc = [0u8; 16];
                enc.copy_from_slice(&payload[enc_off..enc_off + 16]);
                msgs.push(Block::from(enc) ^ mask);
                idx += 1;
            }
            tx.send(OTReceiverOutput { id, msgs });
        }
        Ok(())
    }
}
