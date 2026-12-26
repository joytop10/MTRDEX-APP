// MASTER MTR — Secure Automatic Claim API
// File: api/claim.js
// Node.js Vercel Serverless Function
//
// IMPORTANT:
// Never put secrets in this file.
// Configure all secrets in Vercel Environment Variables.

import {
  Address,
  beginCell,
  toNano
} from "@ton/core";

import {
  mnemonicToPrivateKey,
  keyPairFromSeed
} from "@ton/crypto";

import {
  pbkdf2Sync,
  createHmac
} from "node:crypto";

import {
  TonClient,
  WalletContractV4,
  WalletContractV5R1,
  WalletContractV3R2,
  internal
} from "@ton/ton";

const JETTON_TRANSFER_OP = 0x0f8a7ea5;

const MASTER_JETTON =
  process.env.JETTON_MASTER ||
  "EQA5jr98D46J07_hHiJ2kK9pK1uM3gcDhxBXHj7j0Xr9xuys";

const TOKEN_DECIMALS =
  Number(process.env.TOKEN_DECIMALS || 9);

const PROJECT_ID =
  process.env.FIREBASE_PROJECT_ID || "mtrdex";

const TONAPI = "https://tonapi.io/v2";

const sleep = (ms) =>
  new Promise(resolve => setTimeout(resolve, ms));

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error("MISSING_ENV_" + name);
  return value;
}

function rawAddress(value) {
  return Address.parse(value).toRawString();
}

function firestoreValue(doc, key) {
  return doc?.fields?.[key];
}

function str(doc, key) {
  const v = firestoreValue(doc, key);
  return v?.stringValue ?? "";
}

function num(doc, key) {
  const v = firestoreValue(doc, key);
  return Number(v?.doubleValue ?? v?.integerValue ?? 0);
}

function integerString(value) {
  return String(Math.trunc(Number(value) || 0));
}

// Avoid floating-point errors when converting token amounts.
function toTokenUnits(value, decimals = TOKEN_DECIMALS) {
  const text = String(value).trim();

  if (!/^\d+(\.\d+)?$/.test(text)) {
    throw new Error("INVALID_TOKEN_AMOUNT");
  }

  const [whole, fraction = ""] = text.split(".");

  if (fraction.length > decimals) {
    throw new Error("TOO_MANY_DECIMAL_PLACES");
  }

  return (
    BigInt(whole) * (10n ** BigInt(decimals)) +
    BigInt((fraction + "0".repeat(decimals)).slice(0, decimals) || "0")
  );
}

// --------------------------------------------------
// FIRESTORE AUTHENTICATION
// --------------------------------------------------

function base64url(value) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

async function firestoreToken() {
  const email = requiredEnv("FIREBASE_CLIENT_EMAIL");

  const privateKey = requiredEnv("FIREBASE_PRIVATE_KEY")
    .replace(/\\n/g, "\n")
    .replace(/^["']|["']$/g, "");

  const now = Math.floor(Date.now() / 1000);

  const header = base64url(
    JSON.stringify({ alg: "RS256", typ: "JWT" })
  );

  const payload = base64url(
    JSON.stringify({
      iss: email,
      scope: "https://www.googleapis.com/auth/datastore",
      aud: "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600
    })
  );

  const unsigned = `${header}.${payload}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    Uint8Array.from(
      Buffer.from(
        privateKey
          .replace("-----BEGIN PRIVATE KEY-----", "")
          .replace("-----END PRIVATE KEY-----", "")
          .replace(/\s/g, ""),
        "base64"
      )
    ),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(unsigned)
  );

  const jwt =
    unsigned + "." + base64url(Buffer.from(signature));

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body:
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" +
        "&assertion=" + encodeURIComponent(jwt)
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("FIREBASE_AUTH_FAILED");
  }

  return data.access_token;
}

// --------------------------------------------------
// FIRESTORE REST
// --------------------------------------------------

function fsUrl(path) {
  return (
    `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}` +
    `/databases/(default)/documents/${path}`
  );
}

async function fsGet(token, path) {
  const response = await fetch(fsUrl(path), {
    headers: {
      Authorization: `Bearer ${token}`
    }
  });

  if (response.status === 404) return null;

  if (!response.ok) {
    throw new Error("FIRESTORE_READ_FAILED");
  }

  return response.json();
}

async function fsPatch(token, path, fields, updateTime) {
  const params = new URLSearchParams();

  for (const key of Object.keys(fields)) {
    params.append("updateMask.fieldPaths", key);
  }

  // Optimistic concurrency protection.
  if (updateTime) {
    params.set("currentDocument.updateTime", updateTime);
  }

  const response = await fetch(
    `${fsUrl(path)}?${params.toString()}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ fields })
    }
  );

  if (!response.ok) {
    const errorText = await response.text();

    if (response.status === 409 || response.status === 400) {
      throw new Error("CLAIM_LOCK_CONFLICT");
    }

    throw new Error(
      "FIRESTORE_UPDATE_FAILED: " + errorText.slice(0, 300)
    );
  }

  return response.json();
}

// --------------------------------------------------
// TONAPI
// --------------------------------------------------

async function tonApi(path) {
  const headers = {};

  if (process.env.TONAPI_KEY) {
    headers.Authorization = `Bearer ${process.env.TONAPI_KEY}`;
  }

  const response = await fetch(TONAPI + path, { headers });

  if (!response.ok) {
    throw new Error("TONAPI_ERROR_" + response.status);
  }

  return response.json();
}

async function getJettonBalance(ownerAddress) {
  const owner = rawAddress(ownerAddress);
  const master = Address.parse(MASTER_JETTON).toString();

  const info = await tonApi(
    `/accounts/${encodeURIComponent(owner)}/jettons/${encodeURIComponent(master)}`
  );

  return BigInt(info.balance || "0");
}

async function getTonBalance(ownerAddress) {
  const owner = rawAddress(ownerAddress);

  const info = await tonApi(
    `/accounts/${encodeURIComponent(owner)}`
  );

  return BigInt(info.balance || "0");
}

// --------------------------------------------------
// FEE VERIFICATION
// --------------------------------------------------

async function verifyFee(claim) {
  const feeTon = num(claim, "feeTon");

  if (feeTon <= 0) return true;

  const adminAddress = rawAddress(
    requiredEnv("ADMIN_FEE_ADDRESS")
  );

  const userAddress = rawAddress(
    str(claim, "walletAddress")
  );

  const feeNano = toNano(String(feeTon));

  const claimTime = num(claim, "timestampMs");

  if (!claimTime) {
    throw new Error("CLAIM_TIMESTAMP_MISSING");
  }

  // Keep the existing frontend BOC as an audit requirement.
  // The actual payment is verified independently on-chain.
  if (!str(claim, "feeBoc")) {
    return false;
  }

  const transactions = await tonApi(
    `/blockchain/accounts/${encodeURIComponent(adminAddress)}/transactions?limit=100`
  );

  for (const tx of transactions.transactions || []) {
    const msg = tx.in_msg;

    if (!msg) continue;

    if (!msg.source?.address || !msg.destination?.address) {
      continue;
    }

    let sender;
    let destination;

    try {
      sender = rawAddress(msg.source.address);
      destination = rawAddress(msg.destination.address);
    } catch {
      continue;
    }

    // Exact sender and exact fee destination.
    if (sender !== userAddress) continue;
    if (destination !== adminAddress) continue;

    // Payment must be after the claim was created.
    if (Number(tx.utime || 0) * 1000 < claimTime - 60_000) {
      continue;
    }

    // Do not accept underpayments.
    if (BigInt(msg.value || "0") < feeNano) continue;

    return true;
  }

  return false;
}

// --------------------------------------------------
// WALLET KEY DERIVATION
// --------------------------------------------------

function keyPairFromBip39(words) {
  const seed = pbkdf2Sync(
    words.join(" "),
    "mnemonic",
    2048,
    64,
    "sha512"
  );

  let I = createHmac("sha512", "ed25519 seed")
    .update(seed)
    .digest();

  let key = I.subarray(0, 32);
  let chain = I.subarray(32);

  for (const index of [44, 607, 0]) {
    const data = Buffer.alloc(37);

    data[0] = 0;
    key.copy(data, 1);
    data.writeUInt32BE(index + 0x80000000, 33);

    I = createHmac("sha512", chain)
      .update(data)
      .digest();

    key = I.subarray(0, 32);
    chain = I.subarray(32);
  }

  return keyPairFromSeed(key);
}

async function paymentKeyPair() {
  const words = requiredEnv("PAYMENT_WALLET_MNEMONIC")
    .trim()
    .split(/\s+/);

  if (words.length === 12) {
    return keyPairFromBip39(words);
  }

  return mnemonicToPrivateKey(words);
}

async function paymentWalletCandidates() {
  const keyPair = await paymentKeyPair();

  return [
    {
      name: "v5r1",
      wallet: WalletContractV5R1.create({
        workchain: 0,
        publicKey: keyPair.publicKey
      }),
      keyPair
    },
    {
      name: "v4",
      wallet: WalletContractV4.create({
        workchain: 0,
        publicKey: keyPair.publicKey
      }),
      keyPair
    },
    {
      name: "v3r2",
      wallet: WalletContractV3R2.create({
        workchain: 0,
        publicKey: keyPair.publicKey
      }),
      keyPair
    }
  ];
}

// --------------------------------------------------
// PAYMENT WALLET BALANCE
// --------------------------------------------------

async function checkPaymentBalance(amountMtr) {
  const requiredMtr = toTokenUnits(amountMtr);

  const candidates = await paymentWalletCandidates();

  const results = await Promise.all(
    candidates.map(async candidate => {
      const address = candidate.wallet.address.toString();

      const [mtrBalance, tonBalance] = await Promise.all([
        getJettonBalance(address),
        getTonBalance(address)
      ]);

      const enoughMtr = mtrBalance >= requiredMtr;

      // Reserve TON for wallet transaction and Jetton gas.
      const enoughTon = tonBalance >= toNano("0.15");

      return {
        ...candidate,
        address,
        mtrBalanceRaw: mtrBalance,
        tonBalanceRaw: tonBalance,
        enoughMtr,
        enoughTon,
        enough: enoughMtr && enoughTon
      };
    })
  );

  return (
    results.find(item => item.enough) ||
    results.sort((a, b) =>
      a.mtrBalanceRaw > b.mtrBalanceRaw ? -1 : 1
    )[0]
  );
}

// --------------------------------------------------
// SEND JETTONS
// --------------------------------------------------

async function sendJettons(toAddress, amountMtr, found) {
  const client = new TonClient({
    endpoint: process.env.TONCENTER_ENDPOINT ||
      "https://toncenter.com/api/v2/jsonRPC",
    apiKey: process.env.TONCENTER_API_KEY || undefined
  });

  const contract = client.open(found.wallet);

  const master = Address.parse(MASTER_JETTON);

  const ownerAddress = found.wallet.address;

  const info = await tonApi(
    `/accounts/${encodeURIComponent(ownerAddress.toString())}` +
    `/jettons/${encodeURIComponent(master.toString())}`
  );

  if (!info.wallet_address?.address) {
    throw new Error("SENDER_JETTON_WALLET_NOT_FOUND");
  }

  const jettonWallet = Address.parse(
    info.wallet_address.address
  );

  const amount = toTokenUnits(amountMtr);

  const body = beginCell()
    .storeUint(JETTON_TRANSFER_OP, 32)
    .storeUint(BigInt(Date.now()), 64)
    .storeCoins(amount)
    .storeAddress(Address.parse(toAddress))
    .storeAddress(ownerAddress)
    .storeBit(0)
    .storeCoins(toNano("0.02"))
    .storeBit(0)
    .endCell();

  const seqno = await contract.getSeqno();

  await contract.sendTransfer({
    seqno,
    secretKey: found.keyPair.secretKey,
    messages: [
      internal({
        to: jettonWallet,
        value: toNano("0.08"),
        body
      })
    ]
  });

  return {
    from: ownerAddress.toString(),
    seqno,
    amountRaw: amount.toString()
  };
}

// --------------------------------------------------
// PAYOUT CONFIRMATION
// --------------------------------------------------

async function waitForRecipientBalance(
  recipient,
  balanceBefore,
  amountRaw,
  maxWaitMs = 20_000
) {
  const requiredBalance =
    balanceBefore + BigInt(amountRaw);

  const started = Date.now();

  while (Date.now() - started < maxWaitMs) {
    await sleep(3000);

    try {
      const current = await getJettonBalance(recipient);

      if (current >= requiredBalance) {
        return {
          confirmed: true,
          balance: current.toString()
        };
      }
    } catch (error) {
      // Temporary indexer/network error.
    }
  }

  return {
    confirmed: false,
    balance: null
  };
}

// --------------------------------------------------
// CLAIM PROCESSING
// --------------------------------------------------

async function confirmExistingClaim(token, claimId, claim) {
  const recipient = str(claim, "walletAddress");

  const before = BigInt(
    str(claim, "recipientBalanceBefore") || "0"
  );

  const amountRaw = str(claim, "payoutAmountRaw");

  if (!amountRaw) {
    return {
      ok: false,
      status: str(claim, "status")
    };
  }

  const result = await waitForRecipientBalance(
    recipient,
    before,
    amountRaw,
    20_000
  );

  if (!result.confirmed) {
    return {
      ok: false,
      status: "confirming",
      message: "Payout broadcast. Waiting for wallet confirmation."
    };
  }

  await fsPatch(token, `withdrawals/${claimId}`, {
    status: { stringValue: "completed" },
    completedAtMs: {
      integerValue: String(Date.now())
    },
    recipientBalanceAfter: {
      stringValue: result.balance
    },
    autoNote: {
      stringValue: "Recipient Jetton balance increase detected."
    }
  });

  return {
    ok: true,
    status: "completed"
  };
}

// --------------------------------------------------
// MAIN HANDLER
// --------------------------------------------------

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({
      ok: false,
      error: "METHOD_NOT_ALLOWED"
    });
  }

  try {
    const { claimId, checkAmount } = req.body || {};

    // Existing frontend balance-check endpoint.
    if (checkAmount !== undefined) {
      const amount = Number(checkAmount);

      if (!Number.isFinite(amount) || amount <= 0) {
        throw new Error("INVALID_CHECK_AMOUNT");
      }

      const wallet = await checkPaymentBalance(amount);

      return res.status(200).json({
        ok: true,
        enough: wallet.enough,
        enoughMtr: wallet.enoughMtr,
        enoughTon: wallet.enoughTon,
        mtrBalance:
          Number(wallet.mtrBalanceRaw) / (10 ** TOKEN_DECIMALS),
        tonBalance:
          Number(wallet.tonBalanceRaw) / 1e9
      });
    }

    if (
      typeof claimId !== "string" ||
      !/^[A-Za-z0-9_-]{1,150}$/.test(claimId)
    ) {
      throw new Error("INVALID_CLAIM_ID");
    }

    const token = await firestoreToken();

    const path = `withdrawals/${claimId}`;

    let claim = await fsGet(token, path);

    if (!claim) {
      throw new Error("CLAIM_NOT_FOUND");
    }

    let status = str(claim, "status");

    if (status === "completed") {
      return res.json({
        ok: true,
        status: "completed"
      });
    }

    // Never send a second payout for an existing attempt.
    if (
      status === "confirming" ||
      status === "sending"
    ) {
      if (status === "sending") {
        return res.json({
          ok: false,
          status: "sending",
          message: "Existing payout attempt requires reconciliation."
        });
      }

      return res.json(
        await confirmExistingClaim(token, claimId, claim)
      );
    }

    if (status === "processing") {
      return res.json({
        ok: false,
        status: "processing"
      });
    }

    if (status !== "pending") {
      throw new Error("CLAIM_NOT_PENDING");
    }

    const amount = num(claim, "amount");
    const recipient = str(claim, "walletAddress");

    if (!Number.isFinite(amount) || amount <= 0) {
      throw new Error("INVALID_CLAIM_AMOUNT");
    }

    if (!recipient) {
      throw new Error("RECIPIENT_WALLET_MISSING");
    }

    Address.parse(recipient);

    // ------------------------------------------------
    // ATOMIC CLAIM LOCK
    // ------------------------------------------------

    try {
      await fsPatch(
        token,
        path,
        {
          status: { stringValue: "processing" },
          processingStartedAtMs: {
            integerValue: String(Date.now())
          }
        },
        claim.updateTime
      );
    } catch (error) {
      return res.status(409).json({
        ok: false,
        status: "processing",
        error: "CLAIM_ALREADY_LOCKED"
      });
    }

    claim = await fsGet(token, path);

    // ------------------------------------------------
    // VERIFY FEE
    // ------------------------------------------------

    const feeOk = await verifyFee(claim);

    if (!feeOk) {
      await fsPatch(token, path, {
        status: { stringValue: "pending" },
        autoNote: {
          stringValue: "TON fee not verified."
        }
      });

      return res.json({
        ok: false,
        status: "fee_pending"
      });
    }

    // ------------------------------------------------
    // CHECK FUNDED WALLET
    // ------------------------------------------------

    const found = await checkPaymentBalance(amount);

    if (!found.enough) {
      await fsPatch(token, path, {
        status: { stringValue: "pending" },
        autoNote: {
          stringValue: "Payment wallet has insufficient balance."
        }
      });

      return res.json({
        ok: false,
        status: "payout_failed",
        error: "PAYMENT_WALLET_LOW"
      });
    }

    // ------------------------------------------------
    // RECORD RECIPIENT BASELINE BEFORE PAYOUT
    // ------------------------------------------------

    const recipientBalanceBefore =
      await getJettonBalance(recipient);

    const amountRaw = toTokenUnits(amount);

    // Save sending state BEFORE broadcasting.
    // If server crashes during broadcast, do not blindly retry.
    await fsPatch(token, path, {
      status: { stringValue: "sending" },
      payoutFrom: {
        stringValue: found.address
      },
      payoutWalletVersion: {
        stringValue: found.name
      },
      payoutAmountRaw: {
        stringValue: amountRaw.toString()
      },
      recipientBalanceBefore: {
        stringValue: recipientBalanceBefore.toString()
      },
      payoutStartedAtMs: {
        integerValue: String(Date.now())
      }
    });

    // ------------------------------------------------
    // BROADCAST JETTON TRANSFER
    // ------------------------------------------------

    let sent;

    try {
      sent = await sendJettons(
        recipient,
        amount,
        found
      );
    } catch (error) {
      // Do not automatically reset to pending.
      // A timeout may happen after the network accepted
      // the signed message.
      await fsPatch(token, path, {
        status: { stringValue: "confirming" },
        autoNote: {
          stringValue:
            "Broadcast result uncertain. Manual reconciliation required: " +
            String(error.message || error).slice(0, 250)
        }
      }).catch(() => {});

      return res.json({
        ok: false,
        status: "confirming",
        message: "Checking the payout. Do not submit another claim."
      });
    }

    // ------------------------------------------------
    // SAVE BROADCAST DETAILS
    // ------------------------------------------------

    await fsPatch(token, path, {
      status: { stringValue: "confirming" },
      payoutSeqno: {
        integerValue: String(sent.seqno)
      },
      payoutFrom: {
        stringValue: sent.from
      },
      payoutBroadcastAtMs: {
        integerValue: String(Date.now())
      },
      autoNote: {
        stringValue: "Jetton transfer broadcast. Waiting for confirmation."
      }
    });

    // ------------------------------------------------
    // CHECK RECIPIENT BALANCE
    // ------------------------------------------------

    const confirmation = await waitForRecipientBalance(
      recipient,
      recipientBalanceBefore,
      amountRaw.toString(),
      20_000
    );

    if (!confirmation.confirmed) {
      return res.json({
        ok: false,
        status: "confirming",
        message: "Transfer sent. Waiting for confirmation."
      });
    }

    // ------------------------------------------------
    // COMPLETE ONLY AFTER BALANCE CHANGE
    // ------------------------------------------------

    await fsPatch(token, path, {
      status: { stringValue: "completed" },
      completedAtMs: {
        integerValue: String(Date.now())
      },
      recipientBalanceAfter: {
        stringValue: confirmation.balance
      },
      autoNote: {
        stringValue: "Recipient Jetton balance increase detected."
      }
    });

    return res.json({
      ok: true,
      status: "completed"
    });

  } catch (error) {
    console.error("MASTER MTR CLAIM ERROR:", error);

    return res.status(500).json({
      ok: false,
      error: String(error.message || error)
    });
  }
}
