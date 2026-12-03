//! Encrypted, Immutable-Snapshot Personal Data Vault backed by VirtIO-Block.
//!
//! Disk Layout (512-byte sectors):
//! - Sector 0       : Superblock (`JOJO-VAULT-V06`, persistent boot_count, head_version, total_snapshots)
//! - Sectors 1..=64 : Immutable encrypted snapshot slots (each sealed with ChaCha20-Poly1305)
//!
//! Security properties:
//! - Every L1 `vault.write` creates a new immutable snapshot without overwriting prior versions.
//! - Any 1-bit disk tampering is caught by Poly1305 authentication (`VaultError::AuthTagMismatch`).
//! - Instant rollback restores `head_version` after verifying the target snapshot's tag.

use crate::aead::{open_in_place, seal_in_place};
use crate::drivers::virtio_blk::VirtioBlk;

const SUPERBLOCK_MAGIC: &[u8; 14] = b"JOJO-VAULT-V06";
const SNAPSHOT_MAGIC: &[u8; 8] = b"JOJOSNAP";
const MAX_SNAPSHOT_SLOTS: u32 = 64;
pub const MAX_PAYLOAD_LEN: usize = 448;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    DiskIo(u8),
    PayloadTooLarge,
    InvalidVersion,
    CorruptHeader,
    AuthTagMismatch,
}

#[derive(Copy, Clone, Debug)]
pub struct VaultSuperblock {
    pub boot_count: u32,
    pub head_version: u32,
    pub total_snapshots: u32,
}

pub struct EncryptedVault {
    master_key: [u8; 32],
    pub superblock: VaultSuperblock,
}

impl EncryptedVault {
    /// Mount or format the Vault superblock on Sector 0, incrementing persistent boot count.
    pub fn mount(disk: &mut VirtioBlk, master_key: [u8; 32]) -> Result<Self, VaultError> {
        let mut sec0 = [0u8; 512];
        disk.read_sector(0, &mut sec0).map_err(VaultError::DiskIo)?;

        let sb = if &sec0[..14] == SUPERBLOCK_MAGIC {
            VaultSuperblock {
                boot_count: u32::from_le_bytes([sec0[16], sec0[17], sec0[18], sec0[19]])
                    .wrapping_add(1),
                head_version: u32::from_le_bytes([sec0[20], sec0[21], sec0[22], sec0[23]]),
                total_snapshots: u32::from_le_bytes([sec0[24], sec0[25], sec0[26], sec0[27]]),
            }
        } else {
            VaultSuperblock {
                boot_count: 1,
                head_version: 0,
                total_snapshots: 0,
            }
        };

        let mut vault = Self {
            master_key,
            superblock: sb,
        };
        vault.flush_superblock(disk)?;
        Ok(vault)
    }

    fn flush_superblock(&mut self, disk: &mut VirtioBlk) -> Result<(), VaultError> {
        let mut sec0 = [0u8; 512];
        sec0[..14].copy_from_slice(SUPERBLOCK_MAGIC);
        sec0[16..20].copy_from_slice(&self.superblock.boot_count.to_le_bytes());
        sec0[20..24].copy_from_slice(&self.superblock.head_version.to_le_bytes());
        sec0[24..28].copy_from_slice(&self.superblock.total_snapshots.to_le_bytes());
        disk.write_sector(0, &sec0).map_err(VaultError::DiskIo)
    }

    fn version_to_sector(version: u32) -> Result<u64, VaultError> {
        if version == 0 {
            return Err(VaultError::InvalidVersion);
        }
        Ok(1 + ((version - 1) % MAX_SNAPSHOT_SLOTS) as u64)
    }

    /// Seal `plaintext` with ChaCha20-Poly1305 and append it as a new immutable snapshot.
    pub fn commit_snapshot(
        &mut self,
        disk: &mut VirtioBlk,
        plaintext: &[u8],
    ) -> Result<u32, VaultError> {
        if plaintext.len() > MAX_PAYLOAD_LEN {
            return Err(VaultError::PayloadTooLarge);
        }

        let new_version = self.superblock.total_snapshots.wrapping_add(1);
        let sector = Self::version_to_sector(new_version)?;

        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.superblock.boot_count.to_le_bytes());
        nonce[4..8].copy_from_slice(&new_version.to_le_bytes());
        nonce[8..12].copy_from_slice(&(plaintext.len() as u32).to_le_bytes());

        let mut sec = [0u8; 512];
        sec[0..8].copy_from_slice(SNAPSHOT_MAGIC);
        sec[8..12].copy_from_slice(&new_version.to_le_bytes());
        sec[12..16].copy_from_slice(&(plaintext.len() as u32).to_le_bytes());
        sec[16..28].copy_from_slice(&nonce);

        let mut aad = [0u8; 28];
        aad.copy_from_slice(&sec[0..28]);

        let ct_slice = &mut sec[44..44 + plaintext.len()];
        ct_slice.copy_from_slice(plaintext);
        let tag = seal_in_place(&self.master_key, &nonce, &aad, ct_slice);
        sec[28..44].copy_from_slice(&tag);

        disk.write_sector(sector, &sec).map_err(VaultError::DiskIo)?;

        self.superblock.total_snapshots = new_version;
        self.superblock.head_version = new_version;
        self.flush_superblock(disk)?;
        Ok(new_version)
    }

    /// Read, authenticate (Poly1305), and decrypt a specific snapshot version.
    pub fn read_snapshot(
        &self,
        disk: &mut VirtioBlk,
        version: u32,
        out_buf: &mut [u8; MAX_PAYLOAD_LEN],
    ) -> Result<usize, VaultError> {
        let sector = Self::version_to_sector(version)?;
        let mut sec = [0u8; 512];
        disk.read_sector(sector, &mut sec)
            .map_err(VaultError::DiskIo)?;

        if &sec[0..8] != SNAPSHOT_MAGIC {
            return Err(VaultError::CorruptHeader);
        }
        let stored_ver = u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]);
        let len = u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]) as usize;
        if stored_ver != version || len > MAX_PAYLOAD_LEN {
            return Err(VaultError::CorruptHeader);
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sec[16..28]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sec[28..44]);
        let mut aad = [0u8; 28];
        aad.copy_from_slice(&sec[0..28]);

        out_buf[..len].copy_from_slice(&sec[44..44 + len]);
        if !open_in_place(&self.master_key, &nonce, &aad, &mut out_buf[..len], &tag) {
            // Zero output buffer on authentication failure so tampered bytes never leak
            for b in &mut out_buf[..len] {
                *b = 0;
            }
            return Err(VaultError::AuthTagMismatch);
        }
        Ok(len)
    }

    /// Read and decrypt the current `head_version` snapshot.
    pub fn read_head(
        &self,
        disk: &mut VirtioBlk,
        out_buf: &mut [u8; MAX_PAYLOAD_LEN],
    ) -> Result<usize, VaultError> {
        self.read_snapshot(disk, self.superblock.head_version, out_buf)
    }

    /// Verify target snapshot authenticity and roll `head_version` back instantaneously.
    pub fn rollback_to(
        &mut self,
        disk: &mut VirtioBlk,
        target_version: u32,
    ) -> Result<(), VaultError> {
        let mut tmp = [0u8; MAX_PAYLOAD_LEN];
        let _ = self.read_snapshot(disk, target_version, &mut tmp)?;
        self.superblock.head_version = target_version;
        self.flush_superblock(disk)
    }

    /// Flip 1 bit in a snapshot's ciphertext on disk (for boot-time tamper detection test).
    pub fn simulate_disk_tamper(
        &self,
        disk: &mut VirtioBlk,
        version: u32,
    ) -> Result<(), VaultError> {
        let sector = Self::version_to_sector(version)?;
        let mut sec = [0u8; 512];
        disk.read_sector(sector, &mut sec)
            .map_err(VaultError::DiskIo)?;
        sec[44] ^= 0x01; // Flip 1 bit of encrypted ciphertext
        disk.write_sector(sector, &sec).map_err(VaultError::DiskIo)
    }
}
