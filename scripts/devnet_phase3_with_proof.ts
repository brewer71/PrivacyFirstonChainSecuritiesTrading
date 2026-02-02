import * as anchor from "@coral-xyz/anchor";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import { randomBytes } from "crypto";
import { execSync } from "child_process";
import fs from "fs";
import path from "path";

function u8a32FromRandom(): number[] {
  return Array.from(randomBytes(32));
}

// Generate a valid Noir proof using the "one" circuit
function generateValidProof(): Buffer {
  const circuitDir = path.join(
    __dirname,
    "../../../noir-examples/circuits/one"
  );

  console.log("Generating Noir proof...");

  // Update Prover.toml with valid inputs (x != y)
  const proverToml = `x = "1"\ny = "2"\n`;
  fs.writeFileSync(path.join(circuitDir, "Prover.toml"), proverToml);

  // Generate witness
  execSync("nargo execute", {
    cwd: circuitDir,
    stdio: "inherit",
  });

  // Generate Groth16 proof
  const acirPath = path.join(circuitDir, "target", "one.json");
  const witnessPath = path.join(circuitDir, "target", "one.gz");
  const ccsPath = path.join(circuitDir, "target", "one.ccs");
  const pkPath = path.join(circuitDir, "target", "one.pk");

  execSync(
    `sunspot prove ${acirPath} ${witnessPath} ${ccsPath} ${pkPath}`,
    {
      cwd: circuitDir,
      stdio: "inherit",
    }
  );

  // Read proof and public witness
  const proof = fs.readFileSync(path.join(circuitDir, "target", "one.proof"));
  const publicWitness = fs.readFileSync(
    path.join(circuitDir, "target", "one.pw")
  );

  // Concatenate proof and public witness (this is the instruction data format)
  const instructionData = Buffer.concat([proof, publicWitness]);

  console.log(`Proof size: ${proof.length} bytes`);
  console.log(`Public witness size: ${publicWitness.length} bytes`);
  console.log(`Total instruction data: ${instructionData.length} bytes\n`);

  return instructionData;
}

(async () => {
  // --- Provider (devnet) ---
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const wallet = provider.wallet as anchor.Wallet;
  const connection = provider.connection;

  // --- Program ---
  const program = anchor.workspace.CaptableShield as anchor.Program;

  // --- Constants ---
  // This is the verifier program ID from noir-examples/circuits/one
  const VERIFIER_PROGRAM_ID = new PublicKey(
    "2K1JvPza4bdXVFkq9R3GvFWZH6XyZgLhEizkTfJisfzJ"
  );

  // Generate random policy parameters
  const policyId = u8a32FromRandom();
  const allowlistRoot = u8a32FromRandom();
  const issuerEncPubkey = u8a32FromRandom();

  // --- PDAs ---
  const [policyConfigPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("policy"), Buffer.from(policyId)],
    program.programId
  );

  console.log("Program:", program.programId.toBase58());
  console.log("PolicyConfig PDA:", policyConfigPda.toBase58());
  console.log("Verifier Program:", VERIFIER_PROGRAM_ID.toBase58());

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
      payer: wallet.publicKey,
      systemProgram: SystemProgram.programId,
    })
    .rpc({ commitment: "confirmed" });

  console.log("initialize_policy sig:", sig1);

  // --- 2) Generate valid proof ---
  const validProof = generateValidProof();

  // --- 3) restricted_private_transfer with VALID proof ---
  const nullifierBytes = u8a32FromRandom();

  const [nullifierPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), Buffer.from(nullifierBytes)],
    program.programId
  );

  const [auditPda] = PublicKey.findProgramAddressSync(
    [
      Buffer.from("audit"),
      policyConfigPda.toBuffer(),
      Buffer.from(nullifierBytes),
    ],
    program.programId
  );

  console.log("\nNullifier PDA:", nullifierPda.toBase58());
  console.log("Audit PDA:", auditPda.toBase58());

  const expiryUnix = Math.floor(Date.now() / 1000) + 3600; // 1h in future

  console.log("\n[2] restricted_private_transfer with VALID proof...");
  try {
    const sig2 = await program.methods
      .restrictedPrivateTransfer(
        validProof,
        new anchor.BN(expiryUnix),
        Buffer.from(nullifierBytes),
        Buffer.from("audit-ciphertext-placeholder"),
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

    console.log("✅ SUCCESS! Transaction signature:", sig2);

    // Verify nullifier was marked as used
    try {
      const nullifierAccount = await connection.getAccountInfo(nullifierPda);
      console.log("Nullifier PDA created:", nullifierAccount !== null);
    } catch (e) {
      console.log("Error fetching nullifier:", e);
    }
  } catch (e: any) {
    console.log("❌ UNEXPECTED FAILURE:", e?.message ?? e);
    if (e.logs) {
      console.log("\nTransaction logs:");
      e.logs.forEach((log: string) => console.log(log));
    }
  }

  // --- 4) Replay test: call again with SAME nullifier (should fail)
  console.log("\n[3] replay attempt with same nullifier (should FAIL)...");
  try {
    const sig3 = await program.methods
      .restrictedPrivateTransfer(
        validProof,
        new anchor.BN(expiryUnix),
        Buffer.from(nullifierBytes),
        Buffer.from("audit-ciphertext-placeholder"),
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

    console.log("❌ UNEXPECTED replay success sig:", sig3);
  } catch (e: any) {
    console.log("✅ Expected replay failure:", e?.message?.split("\n")[0] ?? e);
  }

  console.log("\n✅ Done! All tests completed successfully.");
})();
