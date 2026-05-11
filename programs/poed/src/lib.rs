use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token::{self, Burn, Mint, MintTo, Token, TokenAccount, Transfer},
};

declare_id!("FkRnsmSRu9WkAEwj5RV2eAMLn6N4rTkxgKMG1ESHz4aK");

pub const MINT_DECIMALS: u8 = 6;
pub const HEARTBEAT_DOMAIN: &[u8] = b"POED-HB";

pub mod ed25519_program {
    use anchor_lang::prelude::*;
    declare_id!("Ed25519SigVerify111111111111111111111111111");
}

pub mod instructions_sysvar {
    use anchor_lang::prelude::*;
    declare_id!("Sysvar1nstructions1111111111111111111111111");
}

#[program]
pub mod poed {
    use super::*;

    pub fn initialize_pool(ctx: Context<InitializePool>) -> Result<()> {
        let pool = &mut ctx.accounts.pool;
        pool.authority = ctx.accounts.authority.key();
        pool.total_decayed = 0;
        pool.assets_registered = 0;
        pool.bump = ctx.bumps.pool;
        msg!("PoED insurance pool initialized by {}", pool.authority);
        Ok(())
    }

    pub fn register_asset(
        ctx: Context<RegisterAsset>,
        asset_id: [u8; 32],
        oracle: Pubkey,
        total_supply: u64,
        decay_rate_bps: u16,
        heartbeat_window_secs: i64,
    ) -> Result<()> {
        require!(decay_rate_bps <= 10_000, PoedError::InvalidDecayRate);
        require!(heartbeat_window_secs >= 1, PoedError::WindowTooShort);
        require!(total_supply > 0, PoedError::ZeroSupply);
        require!(oracle != Pubkey::default(), PoedError::InvalidOracle);

        let clock = Clock::get()?;
        let asset_bump = ctx.bumps.asset;
        let mint_key = ctx.accounts.mint.key();
        let owner_key = ctx.accounts.owner.key();
        let asset_key = ctx.accounts.asset.key();

        {
            let asset = &mut ctx.accounts.asset;
            asset.owner = owner_key;
            asset.oracle = oracle;
            asset.asset_id = asset_id;
            asset.mint = mint_key;
            asset.total_supply = total_supply;
            asset.outstanding_supply = total_supply;
            asset.decay_rate_bps = decay_rate_bps;
            asset.heartbeat_window = heartbeat_window_secs;
            asset.last_heartbeat = clock.unix_timestamp;
            asset.last_decay_claim = clock.unix_timestamp;
            asset.decay_accumulated = 0;
            asset.bump = asset_bump;
        }

        {
            let pool = &mut ctx.accounts.pool;
            pool.assets_registered = pool
                .assets_registered
                .checked_add(1)
                .ok_or(PoedError::Overflow)?;
        }

        let bump_arr = [asset_bump];
        let signer_seeds: &[&[u8]] = &[b"asset", asset_id.as_ref(), &bump_arr];
        let signers = &[signer_seeds];

        token::mint_to(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.key(),
                MintTo {
                    mint: ctx.accounts.mint.to_account_info(),
                    to: ctx.accounts.vault.to_account_info(),
                    authority: ctx.accounts.asset.to_account_info(),
                },
                signers,
            ),
            total_supply,
        )?;

        emit!(AssetRegistered {
            asset: asset_key,
            owner: owner_key,
            oracle,
            mint: mint_key,
            total_supply,
            decay_rate_bps,
            heartbeat_window_secs,
            registered_at: clock.unix_timestamp,
        });

        Ok(())
    }

    pub fn submit_heartbeat(
        ctx: Context<SubmitHeartbeat>,
        timestamp: i64,
        nonce: u64,
    ) -> Result<()> {
        let clock = Clock::get()?;

        let last_heartbeat = ctx.accounts.asset.last_heartbeat;
        let asset_id = ctx.accounts.asset.asset_id;
        let asset_oracle = ctx.accounts.asset.oracle;

        require!(timestamp > last_heartbeat, PoedError::HeartbeatStale);
        require!(
            timestamp <= clock.unix_timestamp + 60,
            PoedError::HeartbeatFuture
        );

        let mut expected_msg = Vec::with_capacity(HEARTBEAT_DOMAIN.len() + 32 + 8 + 8);
        expected_msg.extend_from_slice(HEARTBEAT_DOMAIN);
        expected_msg.extend_from_slice(&asset_id);
        expected_msg.extend_from_slice(&timestamp.to_le_bytes());
        expected_msg.extend_from_slice(&nonce.to_le_bytes());

        let ix_info = ctx.accounts.instructions_sysvar.to_account_info();
        let raw = ix_info.try_borrow_data()?;
        let sysvar_data: &[u8] = &raw;

        let current_idx = current_instruction_index(sysvar_data)?;
        require!(current_idx > 0, PoedError::MissingHeartbeatSig);

        let (sig_program, sig_data) = instruction_at(sysvar_data, current_idx - 1)?;
        drop(raw);

        verify_ed25519_sig_data(&sig_program, &sig_data, &asset_oracle, &expected_msg)?;

        let asset = &mut ctx.accounts.asset;
        asset.last_heartbeat = timestamp;

        emit!(HeartbeatAccepted {
            asset: asset.key(),
            oracle: asset.oracle,
            timestamp,
            observed_at: clock.unix_timestamp,
            nonce,
        });

        Ok(())
    }

    pub fn claim_decay(ctx: Context<ClaimDecay>) -> Result<()> {
        let clock = Clock::get()?;
        let now = clock.unix_timestamp;

        let asset_id = ctx.accounts.asset.asset_id;
        let asset_bump = ctx.accounts.asset.bump;
        let last_heartbeat = ctx.accounts.asset.last_heartbeat;
        let last_decay_claim = ctx.accounts.asset.last_decay_claim;
        let heartbeat_window = ctx.accounts.asset.heartbeat_window;
        let outstanding = ctx.accounts.asset.outstanding_supply;
        let decay_rate_bps = ctx.accounts.asset.decay_rate_bps as u128;

        require!(outstanding > 0, PoedError::NothingToDecay);

        let baseline = core::cmp::max(last_heartbeat, last_decay_claim);
        let elapsed = now.checked_sub(baseline).ok_or(PoedError::Overflow)?;
        require!(elapsed > heartbeat_window, PoedError::AssetIsFresh);

        let missed_windows: u128 =
            ((elapsed - heartbeat_window) / heartbeat_window + 1) as u128;

        let raw_decay = (outstanding as u128)
            .checked_mul(decay_rate_bps)
            .ok_or(PoedError::Overflow)?
            .checked_mul(missed_windows)
            .ok_or(PoedError::Overflow)?
            / 10_000u128;

        let decay_amount = core::cmp::min(raw_decay, outstanding as u128) as u64;
        require!(decay_amount > 0, PoedError::NothingToDecay);

        let bump_arr = [asset_bump];
        let signer_seeds: &[&[u8]] = &[b"asset", asset_id.as_ref(), &bump_arr];
        let signers = &[signer_seeds];

        token::burn(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.key(),
                Burn {
                    mint: ctx.accounts.mint.to_account_info(),
                    from: ctx.accounts.vault.to_account_info(),
                    authority: ctx.accounts.asset.to_account_info(),
                },
                signers,
            ),
            decay_amount,
        )?;

        let new_outstanding;
        {
            let asset = &mut ctx.accounts.asset;
            asset.outstanding_supply = asset.outstanding_supply.saturating_sub(decay_amount);
            asset.decay_accumulated = asset
                .decay_accumulated
                .checked_add(decay_amount)
                .ok_or(PoedError::Overflow)?;
            asset.last_decay_claim = now;
            new_outstanding = asset.outstanding_supply;
        }

        {
            let pool = &mut ctx.accounts.pool;
            pool.total_decayed = pool
                .total_decayed
                .checked_add(decay_amount)
                .ok_or(PoedError::Overflow)?;
        }

        emit!(DecayClaimed {
            asset: ctx.accounts.asset.key(),
            keeper: ctx.accounts.keeper.key(),
            amount: decay_amount,
            new_outstanding,
            missed_windows: missed_windows as u64,
            at: now,
        });

        Ok(())
    }

    pub fn redeem(ctx: Context<Redeem>, amount: u64) -> Result<()> {
        let clock = Clock::get()?;
        let now = clock.unix_timestamp;

        let asset_id = ctx.accounts.asset.asset_id;
        let asset_bump = ctx.accounts.asset.bump;
        let last_heartbeat = ctx.accounts.asset.last_heartbeat;
        let heartbeat_window = ctx.accounts.asset.heartbeat_window;
        let vault_balance = ctx.accounts.vault.amount;

        require!(amount > 0, PoedError::ZeroRedeem);
        require!(amount <= vault_balance, PoedError::InsufficientVaultBalance);

        // Freshness gate: must be within the live heartbeat window.
        // We deliberately use `last_heartbeat` only — a keeper's decay claim
        // is not a proof-of-life and must not unlock redemption.
        let elapsed = now.checked_sub(last_heartbeat).ok_or(PoedError::Overflow)?;
        require!(elapsed <= heartbeat_window, PoedError::AssetIsDead);

        let bump_arr = [asset_bump];
        let signer_seeds: &[&[u8]] = &[b"asset", asset_id.as_ref(), &bump_arr];
        let signers = &[signer_seeds];

        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.key(),
                Transfer {
                    from: ctx.accounts.vault.to_account_info(),
                    to: ctx.accounts.owner_token_account.to_account_info(),
                    authority: ctx.accounts.asset.to_account_info(),
                },
                signers,
            ),
            amount,
        )?;

        emit!(Redeemed {
            asset: ctx.accounts.asset.key(),
            owner: ctx.accounts.owner.key(),
            amount,
            at: now,
        });

        Ok(())
    }
}

// ----------------------------- Sysvar parsers -----------------------------

fn current_instruction_index(sysvar_data: &[u8]) -> Result<u16> {
    require!(sysvar_data.len() >= 2, PoedError::MalformedSysvar);
    let n = sysvar_data.len();
    Ok(u16::from_le_bytes([sysvar_data[n - 2], sysvar_data[n - 1]]))
}

fn instruction_at(sysvar_data: &[u8], index: u16) -> Result<(Pubkey, Vec<u8>)> {
    require!(sysvar_data.len() >= 2, PoedError::MalformedSysvar);
    let num_ix = u16::from_le_bytes([sysvar_data[0], sysvar_data[1]]);
    require!(index < num_ix, PoedError::MalformedSysvar);

    let offset_pos = 2usize
        .checked_add((index as usize).checked_mul(2).ok_or(PoedError::MalformedSysvar)?)
        .ok_or(PoedError::MalformedSysvar)?;
    require!(sysvar_data.len() >= offset_pos + 2, PoedError::MalformedSysvar);
    let ix_offset = u16::from_le_bytes([sysvar_data[offset_pos], sysvar_data[offset_pos + 1]]) as usize;

    require!(sysvar_data.len() >= ix_offset + 2, PoedError::MalformedSysvar);
    let num_accounts = u16::from_le_bytes([sysvar_data[ix_offset], sysvar_data[ix_offset + 1]]) as usize;

    let accounts_size = num_accounts.checked_mul(33).ok_or(PoedError::MalformedSysvar)?;
    let accounts_end = ix_offset
        .checked_add(2)
        .and_then(|x| x.checked_add(accounts_size))
        .ok_or(PoedError::MalformedSysvar)?;

    require!(sysvar_data.len() >= accounts_end + 32, PoedError::MalformedSysvar);
    let mut program_id_bytes = [0u8; 32];
    program_id_bytes.copy_from_slice(&sysvar_data[accounts_end..accounts_end + 32]);
    let program_id = Pubkey::new_from_array(program_id_bytes);

    let data_len_pos = accounts_end + 32;
    require!(sysvar_data.len() >= data_len_pos + 2, PoedError::MalformedSysvar);
    let data_len = u16::from_le_bytes([sysvar_data[data_len_pos], sysvar_data[data_len_pos + 1]]) as usize;

    let data_start = data_len_pos + 2;
    require!(sysvar_data.len() >= data_start + data_len, PoedError::MalformedSysvar);

    Ok((program_id, sysvar_data[data_start..data_start + data_len].to_vec()))
}

// ----------------------------- Ed25519 verify -----------------------------

fn verify_ed25519_sig_data(
    program_id: &Pubkey,
    data: &[u8],
    expected_pubkey: &Pubkey,
    expected_message: &[u8],
) -> Result<()> {
    require!(
        *program_id == ed25519_program::ID,
        PoedError::InvalidHeartbeatSigProgram
    );
    require!(data.len() >= 16, PoedError::MalformedHeartbeatSig);
    require!(data[0] == 1, PoedError::MalformedHeartbeatSig);

    let pk_offset = u16::from_le_bytes([data[6], data[7]]) as usize;
    let msg_offset = u16::from_le_bytes([data[10], data[11]]) as usize;
    let msg_size = u16::from_le_bytes([data[12], data[13]]) as usize;

    require!(data.len() >= pk_offset + 32, PoedError::MalformedHeartbeatSig);
    require!(
        &data[pk_offset..pk_offset + 32] == expected_pubkey.as_ref(),
        PoedError::HeartbeatWrongOracle
    );

    require!(data.len() >= msg_offset + msg_size, PoedError::MalformedHeartbeatSig);
    require!(
        &data[msg_offset..msg_offset + msg_size] == expected_message,
        PoedError::HeartbeatMessageMismatch
    );

    Ok(())
}

// ----------------------------- Account contexts -----------------------------

#[derive(Accounts)]
pub struct InitializePool<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + InsurancePool::INIT_SPACE,
        seeds = [b"pool"],
        bump,
    )]
    pub pool: Account<'info, InsurancePool>,

    #[account(mut)]
    pub authority: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(asset_id: [u8; 32])]
pub struct RegisterAsset<'info> {
    #[account(
        init,
        payer = owner,
        space = 8 + Asset::INIT_SPACE,
        seeds = [b"asset", asset_id.as_ref()],
        bump,
    )]
    pub asset: Account<'info, Asset>,

    #[account(
        mut,
        seeds = [b"pool"],
        bump = pool.bump,
    )]
    pub pool: Account<'info, InsurancePool>,

    #[account(
        init,
        payer = owner,
        seeds = [b"mint", asset_id.as_ref()],
        bump,
        mint::decimals = MINT_DECIMALS,
        mint::authority = asset,
    )]
    pub mint: Account<'info, Mint>,

    #[account(
        init,
        payer = owner,
        associated_token::mint = mint,
        associated_token::authority = asset,
    )]
    pub vault: Account<'info, TokenAccount>,

    #[account(mut)]
    pub owner: Signer<'info>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
pub struct SubmitHeartbeat<'info> {
    #[account(
        mut,
        seeds = [b"asset", asset.asset_id.as_ref()],
        bump = asset.bump,
    )]
    pub asset: Account<'info, Asset>,

    pub submitter: Signer<'info>,

    /// CHECK: validated by hard-coded address; we only read its data.
    #[account(address = instructions_sysvar::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ClaimDecay<'info> {
    #[account(
        mut,
        seeds = [b"asset", asset.asset_id.as_ref()],
        bump = asset.bump,
    )]
    pub asset: Account<'info, Asset>,

    #[account(
        mut,
        seeds = [b"pool"],
        bump = pool.bump,
    )]
    pub pool: Account<'info, InsurancePool>,

    #[account(
        mut,
        seeds = [b"mint", asset.asset_id.as_ref()],
        bump,
    )]
    pub mint: Account<'info, Mint>,

    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = asset,
    )]
    pub vault: Account<'info, TokenAccount>,

    pub keeper: Signer<'info>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct Redeem<'info> {
    #[account(
        seeds = [b"asset", asset.asset_id.as_ref()],
        bump = asset.bump,
        has_one = owner @ PoedError::NotAssetOwner,
    )]
    pub asset: Account<'info, Asset>,

    #[account(
        seeds = [b"mint", asset.asset_id.as_ref()],
        bump,
    )]
    pub mint: Account<'info, Mint>,

    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = asset,
    )]
    pub vault: Account<'info, TokenAccount>,

    #[account(
        init_if_needed,
        payer = owner,
        associated_token::mint = mint,
        associated_token::authority = owner,
    )]
    pub owner_token_account: Account<'info, TokenAccount>,

    #[account(mut)]
    pub owner: Signer<'info>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

// ----------------------------- State accounts -----------------------------

#[account]
#[derive(InitSpace)]
pub struct InsurancePool {
    pub authority: Pubkey,
    pub total_decayed: u64,
    pub assets_registered: u64,
    pub bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct Asset {
    pub owner: Pubkey,
    pub oracle: Pubkey,
    pub asset_id: [u8; 32],
    pub mint: Pubkey,
    pub total_supply: u64,
    pub outstanding_supply: u64,
    pub decay_rate_bps: u16,
    pub heartbeat_window: i64,
    pub last_heartbeat: i64,
    pub last_decay_claim: i64,
    pub decay_accumulated: u64,
    pub bump: u8,
}

// ----------------------------- Events -----------------------------

#[event]
pub struct AssetRegistered {
    pub asset: Pubkey,
    pub owner: Pubkey,
    pub oracle: Pubkey,
    pub mint: Pubkey,
    pub total_supply: u64,
    pub decay_rate_bps: u16,
    pub heartbeat_window_secs: i64,
    pub registered_at: i64,
}

#[event]
pub struct HeartbeatAccepted {
    pub asset: Pubkey,
    pub oracle: Pubkey,
    pub timestamp: i64,
    pub observed_at: i64,
    pub nonce: u64,
}

#[event]
pub struct DecayClaimed {
    pub asset: Pubkey,
    pub keeper: Pubkey,
    pub amount: u64,
    pub new_outstanding: u64,
    pub missed_windows: u64,
    pub at: i64,
}

#[event]
pub struct Redeemed {
    pub asset: Pubkey,
    pub owner: Pubkey,
    pub amount: u64,
    pub at: i64,
}

// ----------------------------- Errors -----------------------------

#[error_code]
pub enum PoedError {
    #[msg("decay rate must be <= 10000 bps (100%)")]
    InvalidDecayRate,
    #[msg("heartbeat window must be at least 1 second")]
    WindowTooShort,
    #[msg("total supply must be greater than zero")]
    ZeroSupply,
    #[msg("oracle pubkey cannot be the default/zero pubkey")]
    InvalidOracle,
    #[msg("arithmetic overflow")]
    Overflow,
    #[msg("heartbeat timestamp must be newer than the previous one")]
    HeartbeatStale,
    #[msg("heartbeat timestamp is too far in the future")]
    HeartbeatFuture,
    #[msg("no preceding ed25519 verify instruction found")]
    MissingHeartbeatSig,
    #[msg("preceding instruction is not the ed25519 sigverify program")]
    InvalidHeartbeatSigProgram,
    #[msg("ed25519 sigverify instruction data is malformed")]
    MalformedHeartbeatSig,
    #[msg("heartbeat was signed by an oracle key that doesn't match this asset")]
    HeartbeatWrongOracle,
    #[msg("signed message does not match expected heartbeat payload")]
    HeartbeatMessageMismatch,
    #[msg("Instructions sysvar data is malformed")]
    MalformedSysvar,
    #[msg("asset has zero outstanding supply, nothing to decay")]
    NothingToDecay,
    #[msg("asset is within its heartbeat window, no decay yet")]
    AssetIsFresh,
    #[msg("redeem amount must be greater than zero")]
    ZeroRedeem,
    #[msg("redeem amount exceeds vault balance")]
    InsufficientVaultBalance,
    #[msg("asset heartbeat has lapsed; redemption is blocked")]
    AssetIsDead,
    #[msg("only the registered asset owner can call this instruction")]
    NotAssetOwner,
}
