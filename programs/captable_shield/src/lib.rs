//! # Cap Table Shield - Gate Program
//!
//! This program acts as a privacy-preserving gateway for cap table transfers.
//! It enforces compliance checks using zero-knowledge proofs while maintaining
//! privacy through integration with Privacy Cash and Noir verifiers.
//!
//! ## Architecture
//! - Verifies ZK proofs via CPI to Sunspot verifier programs
//! - Prevents double-spending using nullifier PDAs
//! - Stores encrypted audit trails for regulatory compliance
//! - Delegates actual private transfers to Privacy Cash via CPI

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke;

declare_id!("2sJGFHxAhWvknzYcjVcNxz3AhNDzHP3XCuiTyE6Yh8pb");

#[program]
pub mod captable_shield {
    use super::*;

    /// Initialize a new compliance policy configuration
    ///
    /// # Arguments
    /// * `policy_id` - Unique identifier for this policy
    /// * `allowlist_root` - Merkle root of allowed participants
    /// * `issuer_enc_pubkey` - Issuer's public encryption key for audit access
    ///
    /// This creates a PDA that stores the policy parameters which will be
    /// referenced during restricted transfers.
    pub fn initialize_policy(
        ctx: Context<InitializePolicy>,
        policy_id: [u8; 32],
        allowlist_root: [u8; 32],
        issuer_enc_pubkey: [u8; 32],
        verifier_program_id: Pubkey, // NEW
    ) -> Result<()> {
        let cfg = &mut ctx.accounts.policy_config;
        cfg.policy_id = policy_id;
        cfg.allowlist_root = allowlist_root;
        cfg.issuer_enc_pubkey = issuer_enc_pubkey;
        cfg.verifier_program_id = verifier_program_id; // NEW
        cfg.bump = ctx.bumps.policy_config;
        Ok(())
    }

    /// Execute a privacy-preserving transfer with compliance checks
    ///
    /// # Arguments
    /// * `payload` - Verifier-specific bytes (ZK proof || public inputs)
    /// * `expiry_unix` - Unix timestamp when the proof expires
    /// * `nullifier_bytes` - 32-byte unique nullifier to prevent double-spending
    /// * `audit_ciphertext` - Encrypted audit data for issuer/regulator access
    /// * `pc_ix_data` - Instruction data to pass to Privacy Cash program
    ///
    /// # Flow
    /// 1. Validate proof is not expired
    /// 2. Verify ZK proof via CPI to verifier program
    /// 3. Create nullifier PDA to prevent reuse
    /// 4. Store encrypted audit envelope
    /// 5. Delegate actual transfer to Privacy Cash via CPI
    pub fn restricted_private_transfer(
        ctx: Context<RestrictedPrivateTransfer>,
        payload: Vec<u8>,
        expiry_unix: i64,
        _nullifier_bytes: [u8; 32],
        _audit_ciphertext: Vec<u8>,
        _pc_ix_data: Vec<u8>,
    ) -> Result<()> {
        // Step 0: Check proof expiry
        let now = Clock::get()?.unix_timestamp;
        require!(expiry_unix >= now, GateError::ProofExpired);

        // 1) Bind verifier program (prevents spoof verifier)
        require_keys_eq!(
            ctx.accounts.verifier_program.key(),
            ctx.accounts.policy_config.verifier_program_id,
            GateError::InvalidVerifierProgram
        );

        // 2) CPI into verifier (payload is verifier instruction data)
        let ix = Instruction {
            program_id: ctx.accounts.verifier_program.key(),
            accounts: vec![],
            data: payload,
        };

        invoke(&ix, &[]).map_err(|e| {
            msg!("Verifier CPI failed: {:?}", e);
            error!(GateError::ProofInvalid)
        })?;

        // 3) Consume nullifier (PDA creation already prevents replay)
        ctx.accounts.nullifier_pda.used = true;

        Ok(())
    }
}

// ----- Instruction Contexts -----

/// Account context for initializing a new compliance policy
#[derive(Accounts)]
#[instruction(policy_id: [u8; 32])]
pub struct InitializePolicy<'info> {
    /// The account paying for the PDA creation
    #[account(mut)]
    pub payer: Signer<'info>,

    /// The policy configuration PDA being created
    /// Seeds: ["policy", policy_id]
    #[account(
        init,
        payer = payer,
        space = 8 + PolicyConfig::SIZE,
        seeds = [b"policy", policy_id.as_ref()],
        bump
    )]
    pub policy_config: Account<'info, PolicyConfig>,

    /// System program for PDA creation
    pub system_program: Program<'info, System>,
}

/// Account context for executing a restricted private transfer
///
/// This includes all accounts needed for compliance verification and
/// the actual private transfer execution.
#[derive(Accounts)]
#[instruction(
    payload: Vec<u8>,
    expiry_unix: i64,
    nullifier_bytes: [u8; 32],
    audit_ciphertext: Vec<u8>,
    pc_ix_data: Vec<u8>,
)]
pub struct RestrictedPrivateTransfer<'info> {
    #[account(mut)]
    pub sender: Signer<'info>,

    #[account(
        seeds = [b"policy".as_ref(), policy_config.policy_id.as_ref()],
        bump = policy_config.bump
    )]
    pub policy_config: Account<'info, PolicyConfig>,

    #[account(
        init,
        payer = sender,
        space = 8 + 1,
        seeds = [b"nullifier".as_ref(), nullifier_bytes.as_ref()],
        bump
    )]
    pub nullifier_pda: Account<'info, NullifierUsed>,

    /// CHECK: must match policy_config.verifier_program_id
    pub verifier_program: UncheckedAccount<'info>,

    #[account(
        init,
        payer = sender,
        space = 8 + AuditEnvelope::space(audit_ciphertext_len_hint()),
        seeds = [b"audit".as_ref(), policy_config.key().as_ref(), nullifier_bytes.as_ref()],
        bump
    )]
    pub audit_envelope: Account<'info, AuditEnvelope>,

    pub system_program: Program<'info, System>,
}


// ----- Account Data Structures -----

/// Configuration for a compliance policy
///
/// Stores the parameters that define which participants are allowed
/// and how audit data should be encrypted.
#[account]
pub struct PolicyConfig {
    /// Unique identifier for this policy
    pub policy_id: [u8; 32],
    /// Merkle root of the allowlist (verified in ZK proof)
    pub allowlist_root: [u8; 32],
    /// Issuer's encryption public key for audit decryption
    pub issuer_enc_pubkey: [u8; 32],
    pub verifier_program_id: Pubkey, // NEW
    /// PDA bump seed
    pub bump: u8,
}
impl PolicyConfig {
    pub const SIZE: usize = 32 + 32 + 32 + 32 + 1;
}

/// Nullifier to prevent double-spending
///
/// Once created, this PDA proves that a specific proof has been used.
/// Attempting to use the same nullifier again will fail at the
/// account initialization step.
#[account]
pub struct Nullifier {
    /// The unique nullifier value from the ZK proof
    pub nullifier: [u8; 32],
    /// PDA bump seed
    pub bump: u8,
}
impl Nullifier {
    pub const SIZE: usize = 32 + 1;
}

#[account]
pub struct NullifierUsed {
    pub used: bool,
}

/// Encrypted audit trail for regulatory compliance
///
/// Contains transaction details encrypted with the issuer's public key.
/// This allows authorized parties to decrypt and verify transactions
/// for compliance purposes while maintaining privacy for others.
#[account]
pub struct AuditEnvelope {
    /// Reference to the governing policy
    pub policy_config: Pubkey,
    /// Associated nullifier for this transaction
    pub nullifier: [u8; 32],
    /// Timestamp when this envelope was created
    pub created_unix: i64,
    /// PDA bump seed
    pub bump: u8,
    /// Encrypted audit data (transfer amount, participants, etc.)
    pub ciphertext: Vec<u8>,
}

impl AuditEnvelope {
    /// Calculate the space needed for an AuditEnvelope account
    ///
    /// # Arguments
    /// * `cipher_len` - Expected length of the encrypted ciphertext
    pub fn space(cipher_len: usize) -> usize {
        // Pubkey (32) + nullifier(32) + i64(8) + bump(1) + vec prefix(4) + bytes
        32 + 32 + 8 + 1 + 4 + cipher_len
    }
}

/// Conservative estimate for audit ciphertext size
/// 
/// This is used during account initialization to allocate space.
/// Set conservatively high for POC; optimize based on actual usage.
fn audit_ciphertext_len_hint() -> usize { 512 }

// ----- Custom Errors -----

/// Error codes specific to the Gate program
#[error_code]
pub enum GateError {
    /// The ZK proof has expired and cannot be used
    #[msg("Proof expired")]
    ProofExpired,
    /// The verifier program rejected the ZK proof
    #[msg("Verifier CPI failed")]
    VerifierFailed,
    /// The Privacy Cash transfer failed
    #[msg("Privacy Cash CPI failed")]
    PrivacyCashCpiFailed,
    #[msg("Invalid verifier program for this policy")]
    InvalidVerifierProgram,

    #[msg("Proof verification failed")]
    ProofInvalid,
}

// pub fn debug_expected_nullifier_pda(
//     ctx: Context<DebugExpectedNullifierPda>,
//     nullifier_bytes: [u8; 32],
// ) -> Result<()> {
//     let (expected, bump) = Pubkey::find_program_address(
//         &[b"nullifier".as_ref(), nullifier_bytes.as_ref()],
//         ctx.program_id,
//     );

//     msg!("EXPECTED_NULLIFIER_PDA: {}", expected);
//     msg!("EXPECTED_NULLIFIER_BUMP: {}", bump);
//     Ok(())
// }

// #[derive(Accounts)]
// pub struct DebugExpectedNullifierPda {}