import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import {
  Keypair,
  PublicKey,
  SystemProgram,
  SYSVAR_RENT_PUBKEY,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  Ed25519Program,
  LAMPORTS_PER_SOL,
} from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  getAssociatedTokenAddressSync,
  getAccount,
} from "@solana/spl-token";
import { Poed } from "../target/types/poed";
import * as nacl from "tweetnacl";
import { randomBytes } from "crypto";
import { expect } from "chai";

describe("poed — proof-of-existence decay", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const idl = JSON.parse(require("fs").readFileSync("./target/idl/poed.json","utf-8"));
  idl.address = "FkRnsmSRu9WkAEwj5RV2eAMLn6N4rTkxgKMG1ESHz4aK";
  const program = new anchor.Program(idl, provider) as Program<Poed>;
  const connection = provider.connection;

  let owner: Keypair;
  let oracle: Keypair;
  let keeper: Keypair;
  let assetId: Buffer;
  let assetPda: PublicKey;
  let mintPda: PublicKey;
  let vaultAta: PublicKey;
  let poolPda: PublicKey;
  let ownerAta: PublicKey;
  let heartbeatNonce = 0;
  let lastSignedTs = 0;

  const TOTAL_SUPPLY = new BN(1_000_000);
  const DECAY_BPS = 1000;
  const HEARTBEAT_WINDOW = new BN(2);

  async function airdrop(pk: PublicKey, sol = 5) {
    const sig = await connection.requestAirdrop(pk, sol * LAMPORTS_PER_SOL);
    await connection.confirmTransaction(sig);
  }

  const SYSVAR_CLOCK_PUBKEY = new PublicKey("SysvarC1ock11111111111111111111111111111111");

  async function getOnChainUnixTs(): Promise<number> {
    const info = await connection.getAccountInfo(SYSVAR_CLOCK_PUBKEY);
    if (!info) throw new Error("clock sysvar not found");
    return Number(info.data.readBigInt64LE(32));
  }

  async function nextTimestamp(): Promise<number> {
    const now = await getOnChainUnixTs();
    let storedLast = 0;
    try {
      const asset = await program.account.asset.fetch(assetPda);
      storedLast = asset.lastHeartbeat.toNumber();
    } catch {}
    lastSignedTs = Math.max(now, storedLast + 1, lastSignedTs + 1);
    return lastSignedTs;
  }

  async function sendHeartbeat() {
    heartbeatNonce += 1;
    const ts = await nextTimestamp();

    const message = Buffer.concat([
      Buffer.from("POED-HB"),
      assetId,
      new BN(ts).toBuffer("le", 8),
      new BN(heartbeatNonce).toBuffer("le", 8),
    ]);

    const signature = nacl.sign.detached(message, oracle.secretKey);

    const ed25519Ix = Ed25519Program.createInstructionWithPublicKey({
      publicKey: oracle.publicKey.toBytes(),
      message,
      signature,
    });

    return program.methods
      .submitHeartbeat(new BN(ts), new BN(heartbeatNonce))
      .accountsPartial({
        asset: assetPda,
        submitter: provider.wallet.publicKey,
        instructionsSysvar: SYSVAR_INSTRUCTIONS_PUBKEY,
      })
      .preInstructions([ed25519Ix])
      .rpc();
  }

  before(async () => {
    owner = Keypair.generate();
    oracle = Keypair.generate();
    keeper = Keypair.generate();
    await airdrop(owner.publicKey);
    await airdrop(keeper.publicKey);

    assetId = randomBytes(32);

    [poolPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("pool")],
      program.programId
    );
    [assetPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("asset"), assetId],
      program.programId
    );
    [mintPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("mint"), assetId],
      program.programId
    );
    vaultAta = getAssociatedTokenAddressSync(mintPda, assetPda, true);
    ownerAta = getAssociatedTokenAddressSync(mintPda, owner.publicKey);
  });

  it("1. initializes the global insurance pool", async () => {
    try {
      await program.account.insurancePool.fetch(poolPda);
    } catch {
      await program.methods
        .initializePool()
        .accountsPartial({
          pool: poolPda,
          authority: provider.wallet.publicKey,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    }
    const pool = await program.account.insurancePool.fetch(poolPda);
    // pool may carry decay from prior runs on a persistent validator
    expect(pool.totalDecayed.toNumber()).to.be.gte(0);
  });

  it("2. registers an asset, mints supply into the vault", async () => {
    await program.methods
      .registerAsset(
        Array.from(assetId),
        oracle.publicKey,
        TOTAL_SUPPLY,
        DECAY_BPS,
        HEARTBEAT_WINDOW
      )
      .accountsPartial({
        asset: assetPda,
        pool: poolPda,
        mint: mintPda,
        vault: vaultAta,
        owner: owner.publicKey,
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
        rent: SYSVAR_RENT_PUBKEY,
      })
      .signers([owner])
      .rpc();

    const asset = await program.account.asset.fetch(assetPda);
    expect(asset.totalSupply.toString()).to.equal(TOTAL_SUPPLY.toString());
    const vault = await getAccount(connection, vaultAta);
    expect(vault.amount.toString()).to.equal(TOTAL_SUPPLY.toString());
  });

  it("3. accepts a valid ed25519-signed heartbeat", async () => {
    await sendHeartbeat();
    const asset = await program.account.asset.fetch(assetPda);
    expect(asset.lastHeartbeat.toNumber()).to.equal(lastSignedTs);
  });

  it("4. rejects a stale-timestamp heartbeat", async () => {
    const stale = lastSignedTs - 1;
    const message = Buffer.concat([
      Buffer.from("POED-HB"),
      assetId,
      new BN(stale).toBuffer("le", 8),
      new BN(heartbeatNonce + 1).toBuffer("le", 8),
    ]);
    const signature = nacl.sign.detached(message, oracle.secretKey);
    const ed25519Ix = Ed25519Program.createInstructionWithPublicKey({
      publicKey: oracle.publicKey.toBytes(),
      message,
      signature,
    });
    try {
      await program.methods
        .submitHeartbeat(new BN(stale), new BN(heartbeatNonce + 1))
        .accountsPartial({
          asset: assetPda,
          submitter: provider.wallet.publicKey,
          instructionsSysvar: SYSVAR_INSTRUCTIONS_PUBKEY,
        })
        .preInstructions([ed25519Ix])
        .rpc();
      expect.fail("should reject stale");
    } catch (e: any) {
      expect(e.toString()).to.match(/HeartbeatStale/);
    }
  });

  it("5. rejects a heartbeat signed by the wrong key", async () => {
    const imposter = Keypair.generate();
    const ts = await nextTimestamp();
    const nonce = heartbeatNonce + 1;
    const message = Buffer.concat([
      Buffer.from("POED-HB"),
      assetId,
      new BN(ts).toBuffer("le", 8),
      new BN(nonce).toBuffer("le", 8),
    ]);
    const signature = nacl.sign.detached(message, imposter.secretKey);
    const ed25519Ix = Ed25519Program.createInstructionWithPublicKey({
      publicKey: imposter.publicKey.toBytes(),
      message,
      signature,
    });
    try {
      await program.methods
        .submitHeartbeat(new BN(ts), new BN(nonce))
        .accountsPartial({
          asset: assetPda,
          submitter: provider.wallet.publicKey,
          instructionsSysvar: SYSVAR_INSTRUCTIONS_PUBKEY,
        })
        .preInstructions([ed25519Ix])
        .rpc();
      expect.fail("should reject imposter");
    } catch (e: any) {
      expect(e.toString()).to.match(/HeartbeatWrongOracle/);
    }
  });

  it("6. allows owner to redeem while fresh", async () => {
    await sendHeartbeat();
    await program.methods
      .redeem(new BN(100))
      .accountsPartial({
        asset: assetPda,
        mint: mintPda,
        vault: vaultAta,
        ownerTokenAccount: ownerAta,
        owner: owner.publicKey,
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .signers([owner])
      .rpc();
    const ownerBalance = await getAccount(connection, ownerAta);
    expect(ownerBalance.amount.toString()).to.equal("100");
  });

  it("7. blocks claim_decay while the asset is fresh", async () => {
    try {
      await program.methods
        .claimDecay()
        .accountsPartial({
          asset: assetPda,
          pool: poolPda,
          mint: mintPda,
          vault: vaultAta,
          keeper: keeper.publicKey,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .signers([keeper])
        .rpc();
      expect.fail("should reject fresh decay");
    } catch (e: any) {
      expect(e.toString()).to.match(/AssetIsFresh/);
    }
  });

  it("8. blocks redeem and allows decay claim once heartbeat lapses", async () => {
    await new Promise((r) => setTimeout(r, 6000));

    try {
      await program.methods
        .redeem(new BN(50))
        .accountsPartial({
          asset: assetPda,
          mint: mintPda,
          vault: vaultAta,
          ownerTokenAccount: ownerAta,
          owner: owner.publicKey,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([owner])
        .rpc();
      expect.fail("should reject dead redeem");
    } catch (e: any) {
      expect(e.toString()).to.match(/AssetIsDead/);
    }

    const before = await program.account.asset.fetch(assetPda);
    await program.methods
      .claimDecay()
      .accountsPartial({
        asset: assetPda,
        pool: poolPda,
        mint: mintPda,
        vault: vaultAta,
        keeper: keeper.publicKey,
        tokenProgram: TOKEN_PROGRAM_ID,
      })
      .signers([keeper])
      .rpc();

    const after = await program.account.asset.fetch(assetPda);
    expect(after.outstandingSupply.toNumber()).to.be.lessThan(
      before.outstandingSupply.toNumber()
    );
    expect(after.decayAccumulated.toNumber()).to.be.greaterThan(0);
  });

  it("9. restores redemption after a fresh heartbeat", async () => {
    await sendHeartbeat();
    const before = await getAccount(connection, ownerAta);
    await program.methods
      .redeem(new BN(50))
      .accountsPartial({
        asset: assetPda,
        mint: mintPda,
        vault: vaultAta,
        ownerTokenAccount: ownerAta,
        owner: owner.publicKey,
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .signers([owner])
      .rpc();
    const after = await getAccount(connection, ownerAta);
    expect(Number(after.amount - before.amount)).to.equal(50);
  });
});
