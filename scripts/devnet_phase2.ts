import * as anchor from "@coral-xyz/anchor";
import { PublicKey, SystemProgram, Keypair } from "@solana/web3.js";
import { randomBytes } from "crypto";
// import idl from "../target/idl/captable_shield.json";

// const programId = new PublicKey("2sJGFHxAhWvknzYcjVcNxz3AhNDzHP3XCuiTyE6Yh8pb");
// const program = new anchor.Program(idl as anchor.Idl, programId, provider);

function u8a32FromRandom(): number[] {
  return Array.from(randomBytes(32));
}

function u8a32FromHex32(hex: string): number[] {
  // hex string must be 64 chars (32 bytes)
  if (hex.startsWith("0x")) hex = hex.slice(2);
  if (hex.length !== 64) throw new Error("Expected 32-byte hex (64 chars)");
  const out: number[] = [];
  for (let i = 0; i < 64; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));
  return out;
}

(async () => {
  // --- Provider (devnet) ---
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const wallet = provider.wallet as anchor.Wallet;
  const connection = provider.connection;

  // --- Program ---
  // Anchor automatically loads IDL from target/idl if present after build/deploy.
  const program = anchor.workspace.CaptableShield as anchor.Program;

  // --- Constants ---
  const VERIFIER_PROGRAM_ID = new PublicKey(
    "2K1JvPza4bdXVFkq9R3GvFWZH6XyZgLhEizkTfJisfzJ"
  );

  // You can pick any 32 bytes as policy_id for now.
  const policyId = u8a32FromRandom();

  // allowlist_root: placeholder 32 bytes for now
  const allowlistRoot = u8a32FromRandom();

  // issuer encryption pubkey: placeholder 32 bytes for now
  const issuerEncPubkey = u8a32FromRandom();

  // --- PDAs (must match your Anchor seeds) ---
  // Policy PDA seed = ["policy", policy_id]
  const [policyConfigPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("policy"), Buffer.from(policyId)],
    program.programId
  );

  console.log("Program:", program.programId.toBase58());
  console.log("PolicyConfig PDA:", policyConfigPda.toBase58());

  // --- 1) Initialize policy ---
  console.log("\n[1] initialize_policy...");
  const sig1 = await program.methods
    .initializePolicy(
      policyId,
      allowlistRoot,
      issuerEncPubkey,
      VERIFIER_PROGRAM_ID
    )
    .accounts({
      policyConfig: policyConfigPda,
      authority: wallet.publicKey,
      systemProgram: SystemProgram.programId,
    })
    .rpc({ commitment: "confirmed" });

  console.log("initialize_policy sig:", sig1);

  // --- 2) restricted_private_transfer (expected ProofInvalid until we pass real payload) ---
  // Nullifier: fixed so we can test replay
  const nullifierBytesArr = u8a32FromRandom();
//   const nullifierSeed = Buffer.from(nullifierBytesArr); // Buffer for PDA derivation
  const nullifierBytes = Buffer.from(nullifierBytesArr);   // must be 32 bytes
//   console.log("\n[debug] expected nullifier pda according to program...");
//   await program.methods
//    .debugExpectedNullifierPda(nullifierBytesArr)   // number[] length 32
//    .rpc({ commitment: "confirmed" });
  const [nullifierPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), nullifierBytes],
    program.programId
  );



  const [auditPda] = PublicKey.findProgramAddressSync(
    [
      Buffer.from("audit"),policyConfigPda.toBuffer(),
      nullifierBytes,
    ],
    program.programId
  );

  console.log("\nNullifier PDA:", nullifierPda.toBase58());
  console.log("Audit PDA:", auditPda.toBase58());

  // Dummy payload - verifier should reject
  const payload = Buffer.from([1, 2, 3, 4]);                // still invalid proof on purpose
  const expiryUnix = Math.floor(Date.now() / 1000) + 3600; // 1h in future

  console.log("\n[2] restricted_private_transfer (should FAIL with ProofInvalid)...");
  try {
    const sig2 = await program.methods
      .restrictedPrivateTransfer(
        payload,                                           // Buffer
        new anchor.BN(expiryUnix),
        Buffer.from(nullifierBytes),                       // Buffer length 32
        Buffer.from("audit-ciphertext-placeholder"),        // Buffer
        Buffer.from("pc-ix-placeholder") 
      )
      .accounts({
        sender: wallet.publicKey,
        policyConfig: policyConfigPda,
        nullifierPda,
        auditEnvelope: auditPda,
        verifierProgram: VERIFIER_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });

    console.log("UNEXPECTED success sig:", sig2);
  } catch (e: any) {
    console.log("Expected failure:", e?.message ?? e);
  }

  // --- 3) Replay test: call again with SAME nullifier (should fail at PDA init / already in use)
  // NOTE: If the first call failed BEFORE PDA init happened, replay may not trigger.
  // If your program initializes the nullifier PDA before proof verify, replay will trigger.
  console.log("\n[3] replay attempt (should FAIL with already in use / NullifierAlreadyUsed)...");
  try {
    const sig3 = await program.methods
      .restrictedPrivateTransfer(
        payload,                                           // Buffer
        new anchor.BN(expiryUnix),
        Buffer.from(nullifierBytes),                       // Buffer length 32
        Buffer.from("audit-ciphertext-placeholder"),        // Buffer
        Buffer.from("pc-ix-placeholder") 
      )
      .accounts({
        sender: wallet.publicKey,
        policyConfig: policyConfigPda,
        nullifierPda,
        auditEnvelope: auditPda,
        verifierProgram: VERIFIER_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .rpc({ commitment: "confirmed" });

    console.log("UNEXPECTED replay success sig:", sig3);
  } catch (e: any) {
    console.log("Expected replay failure:", e?.message ?? e);
  }

  console.log("\nDone.");
})();
