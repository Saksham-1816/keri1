import express from "express";
import bodyParser from "body-parser";
import cors from "cors";
import crypto from "crypto";
import signify, { SignifyClient } from "signify-ts";
import { waitOperation } from "./wait";

let client1: SignifyClient;
let client2: SignifyClient;

async function initClients() {
  await signify.ready();

  const url = "http://localhost:3901";
  const bootUrl = "http://localhost:3903";

  client1 = new SignifyClient(url, signify.randomPasscode(), signify.Tier.low, bootUrl);
  client2 = new SignifyClient(url, signify.randomPasscode(), signify.Tier.low, bootUrl);
  
  console.log("Client passcodes generated. Booting and connecting clients in parallel...");

  await Promise.all([
      client1.boot().then(() => client1.connect()),
      client2.boot().then(() => client2.connect())
  ]);
// Ensure both clients are connected
  if (!client1.controller || !client2.controller) {
      throw new Error("A client failed to connect properly.");
  }

  console.log("Clients connected successfully.");
}

const app = express();
app.use(cors());
app.use(bodyParser.json());
//encrypt private key with passphrase
function encryptKey(key: string, passphrase: string) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(
    "aes-256-cbc",
    crypto.createHash("sha256").update(passphrase).digest(),
    iv
  );
  let encrypted = cipher.update(key, "utf8", "base64");
  encrypted += cipher.final("base64");
  return { iv: iv.toString("base64"), data: encrypted };
}
//create aid, encrypt private key with passphrase and return both aid and encrypted key
app.post("/create-aid", async (req, res) => {
  try {
    const { name, passphrase } = req.body;
    const icpResult1 = await client1.identifiers().create(name, {});
    await waitOperation(client1, await icpResult1.op());
    const aid = await client1.identifiers().get(name);
    // extract the signing key
    const keeper = await client1.manager!.get(aid);
    const signer = keeper.signers[0];
const privateKeyBase64 = Buffer.from(signer.raw).toString("base64");

const encryptedKey = encryptKey(privateKeyBase64, passphrase);
    res.json({ success: true, aid, encryptedKey });
  } catch (err: any) {
    console.error("!!! ERROR in /create-aid:", err);
    res.status(500).json({ error: err.message });
  }
});
//get oobi
app.get("/oobi/:name", async (req, res) => {
  try {
    const oobi = await client1.oobis().get(req.params.name, "agent");
    res.json({ success: true, oobi });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});
//resolve oobi
app.post("/resolve-oobi", async (req, res) => {
  try {
    const { url, name } = req.body;
    const op = await client2.oobis().resolve(url, name);
    await waitOperation(client2, op);
    res.json({ success: true });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});
//send message to sign
app.post("/sign", async (req, res) => {
  try {
    const { name, message } = req.body;
    const aid = await client1.identifiers().get(name);
    const keeper = await client1.manager!.get(aid);
    const sigResults = await keeper.sign(signify.b(message));
    res.json({ signature: sigResults[0] });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});
//verify signature
app.post("/verify", async (req, res) => {
  try {
    const { prefix, message, signature } = req.body;
    const state = await client2.keyStates().get(prefix);
    const siger = new signify.Siger({ qb64: signature });
    const verfer = new signify.Verfer({ qb64: state[0].k[0] });
    const verified = verfer.verify(siger.raw, signify.b(message));
    res.json({ verified });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});
//check if the private key actually exists on device
app.post("/verify-signature", async (req, res) => {
  try {
    const { prefix, message, signature } = req.body;
    const state = await client1.keyStates().get(prefix);
    if (!state || !state[0] || !state[0].k[0]) {
      throw new Error("No key state found for this AID");
    }
    const verfer = new signify.Verfer({ qb64: state[0].k[0] });
    const siger  = new signify.Siger({ qb64: signature });
    const verified = verfer.verify(siger.raw, signify.b(message));
      res.json({ verified });
  } catch (err: any) {
    console.error("Verify-signature error:", err);
    res.status(500).json({ error: err.message });
  }
});



const PORT = 3905;
const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

async function main() {
  console.log("1. Initializing clients...");
  await initClients();
  
  console.log("2. Giving clients an extra 3 seconds to settle...");
  await delay(3000); 
  
  console.log("3. Clients initialized. Starting server...");
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`🚀 Backend running on http://0.0.0.0:${PORT}`);
  });
}

main().catch(err => {
    console.error("FAILED TO START SERVER:", err);
    process.exit(1);
});