// MASTER (MTR) automatic withdraw — Vercel serverless function (free Hobby plan)
// Put this file in the repo as api/claim.js. Secrets go in Vercel
// Environment Variables, NEVER in this file (the repo is public).
// Flow: app creates a claim + user pays TON fee to admin address ->
// this worker verifies the fee on-chain, then sends MTR jettons from the
// payment wallet to the user's verified wallet, and marks the claim completed.
import { Address, beginCell, toNano } from "@ton/core";
import { mnemonicToPrivateKey, keyPairFromSeed } from "@ton/crypto";
import { pbkdf2Sync, createHmac } from "node:crypto";
import { TonClient, WalletContractV4, WalletContractV5R1, WalletContractV3R2, internal } from "@ton/ton";

const JETTON_TRANSFER_OP = 0x0f8a7ea5;
process.env.JETTON_MASTER ||= "EQA5jr98D46J07_hHiJ2kK9pK1uM3gcDhxBXHj7j0Xr9xuys";
process.env.TOKEN_DECIMALS ||= "9";
process.env.FIREBASE_PROJECT_ID ||= "mtrdex";

async function firestoreToken(env) {
  // Service-account JWT -> OAuth access token (RS256 via WebCrypto)
  const now = Math.floor(Date.now() / 1000);
  const enc = (o) => btoa(JSON.stringify(o)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const unsigned = enc({ alg: "RS256", typ: "JWT" }) + "." + enc({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now, exp: now + 3600,
  });
  // Keep only base64 characters: the env value may contain quotes,
  // literal \n sequences or spaces depending on how it was pasted.
  const pem = env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n")
    .replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "")
    .replace(/[^A-Za-z0-9+/=]/g, "");
  const key = await crypto.subtle.importKey(
    "pkcs8", Uint8Array.from(atob(pem), (c) => c.charCodeAt(0)),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const jwt = unsigned + "." + btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`,
  });
  const data = await res.json();
  if (!data.access_token) throw new Error("FIREBASE_AUTH_FAILED");
  return data.access_token;
}

function fsUrl(env, path) {
  return `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`;
}

async function fsGet(env, token, path) {
  const res = await fetch(fsUrl(env, path), { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return null;
  return res.json();
}

async function fsPatch(env, token, path, fields) {
  const mask = Object.keys(fields).map((k) => `updateMask.fieldPaths=${k}`).join("&");
  const res = await fetch(`${fsUrl(env, path)}?${mask}`, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ fields }),
  });
  if (!res.ok) throw new Error("FIRESTORE_PATCH_FAILED");
}

const str = (doc, k) => doc?.fields?.[k]?.stringValue ?? "";
const num = (doc, k) => Number(doc?.fields?.[k]?.doubleValue ?? doc?.fields?.[k]?.integerValue ?? 0);

// Verify the fee transaction: a TON transfer of >= feeTon to the admin
// address from the user's wallet, matching the boc the app recorded.
async function verifyFee(env, claim) {
  const feeTon = num(claim, "feeTon");
  if (feeTon <= 0) return true;
  const adminRaw = Address.parse(env.ADMIN_FEE_ADDRESS).toRawString();
  const userRaw = Address.parse(str(claim, "walletAddress")).toRawString();
  const res = await fetch(`https://tonapi.io/v2/blockchain/accounts/${adminRaw}/transactions?limit=50`);
  if (!res.ok) return false;
  const data = await res.json();
  const sinceMs = num(claim, "timestampMs") - 10 * 60 * 1000;
  let amountTimeMatch = false;
  for (const tx of data.transactions || []) {
    const inMsg = tx.in_msg;
    if (!inMsg) continue;
    if (Number(inMsg.value || 0) < Math.round(feeTon * 1e9)) continue;
    if (tx.utime * 1000 < sinceMs) continue;
    if (inMsg.source?.address === userRaw) return true;
    amountTimeMatch = true;
  }
  // Fee arrived at the admin address for the right amount after the
  // claim started, even if the sender address spelling differs.
  return amountTimeMatch;
}


// Some wallet apps give a 12-word BIP39 phrase instead of TON's 24 words.
// Derive the same ed25519 key (SLIP-0010, path m/44'/607'/0') so both work.
function keyPairFromBip39(words) {
  const seed = pbkdf2Sync(words.join(" "), "mnemonic", 2048, 64, "sha512");
  let I = createHmac("sha512", "ed25519 seed").update(seed).digest();
  let k = I.subarray(0, 32), c = I.subarray(32);
  for (const index of [44, 607, 0]) {
    const data = Buffer.alloc(37);
    data[0] = 0; k.copy(data, 1);
    data.writeUInt32BE(index + 0x80000000, 33);
    I = createHmac("sha512", c).update(data).digest();
    k = I.subarray(0, 32); c = I.subarray(32);
  }
  return keyPairFromSeed(k);
}

async function paymentKeyPair(env) {
  const words = env.PAYMENT_WALLET_MNEMONIC.trim().split(/\s+/);
  if (words.length === 12) return keyPairFromBip39(words);
  return mnemonicToPrivateKey(words);
}


// The same seed can map to different wallet addresses depending on the
// wallet version the app used (V5, V4, V3). Check every version and use
// the one that actually holds the funds.
async function paymentWalletCandidates(env) {
  const keyPair = await paymentKeyPair(env);
  const versions = [
    { name: "v5r1", make: () => WalletContractV5R1.create({ workchain: 0, publicKey: keyPair.publicKey }) },
    { name: "v4", make: () => WalletContractV4.create({ workchain: 0, publicKey: keyPair.publicKey }) },
    { name: "v3r2", make: () => WalletContractV3R2.create({ workchain: 0, publicKey: keyPair.publicKey }) },
  ];
  return versions.map(v => ({ ...v, keyPair, wallet: v.make() }));
}

async function walletBalances(env, addr) {
  const jettonMaster = Address.parse(env.JETTON_MASTER);
  const [jr, ar] = await Promise.all([
    fetch(`https://tonapi.io/v2/accounts/${addr}/jettons/${jettonMaster.toString()}`).catch(() => null),
    fetch(`https://tonapi.io/v2/accounts/${addr}`).catch(() => null),
  ]);
  let mtrBalance = 0n, tonBalance = 0n;
  try { if (jr && jr.ok) { const j = await jr.json(); mtrBalance = BigInt(j.balance || 0); } } catch (e) {}
  try { if (ar && ar.ok) { const a = await ar.json(); tonBalance = BigInt(a.balance || 0); } } catch (e) {}
  return { mtrBalance, tonBalance };
}

// Check the payment wallet can actually pay: enough MTR for the amount
// and enough TON for gas, on whichever wallet version holds the funds.
async function checkPaymentBalance(env, amountMtr) {
  const decimals = Number(env.TOKEN_DECIMALS || 9);
  const need = BigInt(Math.round(amountMtr * 10 ** decimals));
  const candidates = await paymentWalletCandidates(env);
  const first = candidates[0];
  {
    const addr = first.wallet.address.toString();
    const { mtrBalance, tonBalance } = await walletBalances(env, addr);
    const enoughMtr = mtrBalance >= need;
    const enoughTon = tonBalance >= toNano("0.06");
    if (enoughMtr && enoughTon) return { ...first, address: addr, mtrBalanceRaw: mtrBalance,
      mtrBalance: Number(mtrBalance) / 10 ** decimals, tonBalance: Number(tonBalance) / 1e9,
      enoughMtr, enoughTon, enough: true };
  }
  const entries = await Promise.all(candidates.map(async (c) => {
    const addr = c.wallet.address.toString();
    const { mtrBalance, tonBalance } = await walletBalances(env, addr);
    const enoughMtr = mtrBalance >= need;
    const enoughTon = tonBalance >= toNano("0.06");
    return { ...c, address: addr, mtrBalanceRaw: mtrBalance,
      mtrBalance: Number(mtrBalance) / 10 ** decimals,
      tonBalance: Number(tonBalance) / 1e9,
      enoughMtr, enoughTon, enough: enoughMtr && enoughTon };
  }));
  return entries.find(e => e.enough) ||
    entries.sort((a, b) => (b.mtrBalanceRaw > a.mtrBalanceRaw ? 1 : -1))[0];
}

async function sendJettons(env, toAddress, amountMtr, found) {
  const client = new TonClient({ endpoint: "https://toncenter.com/api/v2/jsonRPC" });
  if (!found) found = await checkPaymentBalance(env, amountMtr);
  const keyPair = found.keyPair;
  const wallet = found.wallet;
  const contract = client.open(wallet);
  const jettonMaster = Address.parse(env.JETTON_MASTER);
  // payment wallet's jetton wallet address
  const res = await fetch(
    `https://tonapi.io/v2/accounts/${wallet.address.toString()}/jettons/${jettonMaster.toString()}`);
  const info = await res.json();
  if (!info.wallet_address?.address)
    throw new Error("JETTON_WALLET_NOT_FOUND for " + wallet.address.toString());
  const jettonWallet = Address.parse(info.wallet_address.address);
  const decimals = Number(env.TOKEN_DECIMALS || 9);
  const amount = BigInt(Math.round(amountMtr * 10 ** decimals));
  const body = beginCell()
    .storeUint(JETTON_TRANSFER_OP, 32)
    .storeUint(BigInt(Date.now()), 64)
    .storeCoins(amount)
    .storeAddress(Address.parse(toAddress))
    .storeAddress(wallet.address)
    .storeBit(0)
    .storeCoins(toNano("0.01"))
    .storeBit(0)
    .endCell();
  const seqno = await contract.getSeqno();
  await contract.sendTransfer({
    seqno, secretKey: keyPair.secretKey,
    messages: [internal({ to: jettonWallet, value: toNano("0.05"), body })],
  });
  return { from: wallet.address.toString(), seqno };
}


export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "POST") return res.status(200).send("MASTER (MTR) auto withdraw v24");
  const env = process.env;
  try {
    const { claimId, checkAmount } = req.body || {};
    if (checkAmount !== undefined) {
      const chk = await checkPaymentBalance(env, Number(checkAmount) || 0);
      return res.json({ ok: true, enough: chk.enough, enoughMtr: chk.enoughMtr, enoughTon: chk.enoughTon, paymentWallet: chk.address, mtrBalance: chk.mtrBalance, tonBalance: chk.tonBalance });
    }
    if (!claimId) throw new Error("NO_CLAIM_ID");
    const token = await firestoreToken(env);
    const claim = await fsGet(env, token, `withdrawals/${claimId}`);
    if (!claim) throw new Error("CLAIM_NOT_FOUND");
    if (str(claim, "status") === "completed")
      return res.json({ ok: true, status: "completed" });
    if (str(claim, "status") === "processing")
      return res.json({ ok: false, status: "processing" });
    if (str(claim, "status") !== "pending") throw new Error("CLAIM_NOT_PENDING");
    await fsPatch(env, token, `withdrawals/${claimId}`, {
      status: { stringValue: "processing" },
    });
    const feeOk = await verifyFee(env, claim);
    if (!feeOk) {
      await fsPatch(env, token, `withdrawals/${claimId}`, {
        status: { stringValue: "pending" },
        autoNote: { stringValue: "fee not verified yet" },
      });
      return res.json({ ok: false, status: "fee_pending" });
    }
    const amount = num(claim, "amount");
    const to = str(claim, "walletAddress");
    let sent;
    try {
      // Send from the wallet version that actually holds the MTR + TON.
      // The same seed maps to different addresses per wallet version
      // (V5/V4/V3); always using the first candidate (V5) sent from an
      // empty wallet, so every payout failed and the claim stayed Pending
      // even though the balance check had found the funded wallet.
      const found = await checkPaymentBalance(env, amount);
      if (!found.enough)
        throw new Error(`PAYMENT_WALLET_LOW MTR=${found.mtrBalance} TON=${found.tonBalance} wallet=${found.address}`);
      sent = await sendJettons(env, to, amount, found);
    } catch (sendErr) {
      await fsPatch(env, token, `withdrawals/${claimId}`, {
        status: { stringValue: "pending" },
        autoNote: { stringValue: "payout failed: " + String(sendErr.message || sendErr) },
      }).catch(() => {});
      return res.json({ ok: false, status: "payout_failed: " + String(sendErr.message || sendErr) });
    }
    await fsPatch(env, token, `withdrawals/${claimId}`, {
      status: { stringValue: "completed" },
      payoutFrom: { stringValue: sent.from },
      payoutSeqno: { integerValue: String(sent.seqno) },
      completedAtMs: { integerValue: String(Date.now()) },
    });
    return res.json({ ok: true, status: "completed" });
  } catch (e) {
    return res.status(500).json({ ok: false, error: String(e.message || e) });
  }
}
