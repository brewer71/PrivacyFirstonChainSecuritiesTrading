import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { CaptableShield } from "../target/types/captable_shield";
import { PublicKey, Keypair } from "@solana/web3.js";

describe("captable_shield", () => {
  // Configure the client to use the cluster.
  anchor.setProvider(anchor.AnchorProvider.env());

  const program = anchor.workspace.CaptableShield as Program<CaptableShield>;
  const provider = anchor.AnchorProvider.env();

  it("Initialize a compliance policy", async () => {
    const policyId = Array.from({ length: 32 }, () => Math.floor(Math.random() * 256));
    const allowlistRoot = Array.from({ length: 32 }, () => 0);
    const issuerEncPubkey = Array.from({ length: 32 }, () => 0);
    const verifierProgramId = new PublicKey("FsJ3A3u2vn5cTVofAjvy6y5kwABJAqYWpe4975bi2epH"); // Example verifier

    const [policyConfigPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("policy"), Buffer.from(policyId)],
      program.programId
    );

    console.log("Policy Config PDA:", policyConfigPda.toBase58());

    const tx = await program.methods
      .initializePolicy(
        Buffer.from(policyId),
        Buffer.from(allowlistRoot),
        Buffer.from(issuerEncPubkey),
        verifierProgramId
      )
      .accounts({
        payer: provider.wallet.publicKey,
        policyConfig: policyConfigPda,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();
    
    console.log("Initialize policy transaction signature:", tx);

    // Fetch and verify the account
    const policyAccount = await program.account.policyConfig.fetch(policyConfigPda);
    console.log("Policy account data:", policyAccount);
  });
});
