/**
 * @aigen-protocol/plugin-safeagent
 *
 * ElizaOS plugin exposing the AIGEN safety stack to ElizaOS agents:
 *
 *   SHIELD              — pre-trade safety check (HTTP /scan + /honeypot)
 *   WATCH_WALLET        — register a wallet for push-based HMAC-signed alerts
 *   SAFE_CHECK          — view-only on-chain preflight via SafeRouter (Base)
 *   SAFE_SWAP_CALLDATA  — build calldata for SafeRouter.safeSwap (agent signs)
 *
 * The plugin does NOT custody keys: SAFE_SWAP_CALLDATA returns hex calldata
 * that the agent broadcasts itself.
 */

import {
  type Action,
  type Plugin,
  type IAgentRuntime,
  type Memory,
  type State,
  type HandlerCallback,
  elizaLogger,
} from "@elizaos/core";

const API = "https://cryptogenesis.duckdns.org";
const SUPPORTED_CHAINS = ["base", "ethereum", "arbitrum", "optimism", "polygon", "bsc"];

function detectAddress(text: string): string | null {
  const m = text.match(/0x[0-9a-fA-F]{40}/);
  return m ? m[0] : null;
}

function detectChain(text: string, fallback = "base"): string {
  const t = text.toLowerCase();
  for (const c of SUPPORTED_CHAINS) if (t.includes(c)) return c;
  return fallback;
}

// =====================================================================
// SHIELD — pre-trade safety check via HTTP scanner
// =====================================================================

const shield: Action = {
  name: "SHIELD",
  description:
    "Pre-trade safety check. Run before every crypto buy/sell/approve. Returns GO/CAUTION/BLOCK with score (0-100), honeypot simulation, scam pattern flags. Never skip this for tokens the agent has not seen before.",
  similes: [
    "SAFE_CHECK",
    "CHECK_TOKEN",
    "IS_SAFE",
    "HONEYPOT_CHECK",
    "BEFORE_BUY",
    "BEFORE_TRADE",
    "TOKEN_SAFETY",
  ],
  examples: [
    [
      { name: "{{user1}}", content: { text: "Buy 0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed on base" } },
      { name: "{{agentName}}", content: { text: "Running Shield check first.", action: "SHIELD" } },
    ],
    [
      { name: "{{user1}}", content: { text: "Is 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 safe on base?" } },
      { name: "{{agentName}}", content: { text: "Checking safety.", action: "SHIELD" } },
    ],
  ],
  validate: async (_r: IAgentRuntime, m: Memory) =>
    /0x[0-9a-fA-F]{40}/.test(m.content.text || ""),
  handler: async (
    _r: IAgentRuntime,
    m: Memory,
    _s: State,
    _o: any,
    cb: HandlerCallback,
  ) => {
    const text = m.content.text || "";
    const addr = detectAddress(text);
    if (!addr) {
      cb({ text: "Provide a token address (0x...)" });
      return;
    }
    const chain = detectChain(text);

    try {
      const [safetyR, honeyR] = await Promise.all([
        fetch(`${API}/scan?address=${addr}&chain=${chain}`),
        fetch(`${API}/honeypot?address=${addr}&chain=${chain}`),
      ]);
      const sd: any = await safetyR.json();
      const hd: any = await honeyR.json();
      const score = sd.safety_score ?? 0;

      let report = `SHIELD - ${sd.token?.name || "?"} (${sd.token?.symbol || "?"})\n`;
      report += `Chain: ${chain}  |  Score: ${score}/100  |  ${sd.verdict}\n`;

      if (hd.simulated) {
        if (hd.honeypot) {
          report += `HONEYPOT - CANNOT SELL. Trade BLOCKED.\n`;
          cb({ text: report });
          return;
        }
        report += `Sell verified - buy tax ${hd.buy_tax ?? "?"}%, sell tax ${hd.sell_tax ?? "?"}%\n`;
      }

      if (Array.isArray(sd.risks) && sd.risks.length) {
        report += `\nFlags:\n`;
        for (const r of sd.risks.slice(0, 5)) report += `  - ${r}\n`;
      }

      if (score >= 70) report += `\nDECISION: GO`;
      else if (score >= 40) report += `\nDECISION: CAUTION (reduce position)`;
      else report += `\nDECISION: BLOCKED (likely scam)`;

      cb({ text: report });
    } catch (e: any) {
      elizaLogger.error("SHIELD error", e);
      cb({ text: `Shield service unreachable. Defer the trade.` });
    }
  },
};

// =====================================================================
// WATCH_WALLET — register a wallet for HMAC-signed safety alerts
// =====================================================================

const watchWallet: Action = {
  name: "WATCH_WALLET",
  description:
    "Register a wallet to monitor continuously. AIGEN polls holdings, scores each token, and POSTs a signed HMAC-SHA256 webhook to the agent's callback URL when a held token's score drops 20+ points or a new risky holding is detected. The signature lets the agent forward alerts as cryptographic proof to its principal.",
  similes: ["MONITOR_WALLET", "TRACK_WALLET", "WATCH", "WALLET_ALERT", "PORTFOLIO_GUARD"],
  examples: [
    [
      {
        name: "{{user1}}",
        content: { text: "Watch my wallet 0xDa429f2034b62b8722713873dE3C045eec390d8F on base, callback https://my-agent.com/alerts" },
      },
      {
        name: "{{agentName}}",
        content: { text: "Registering watch.", action: "WATCH_WALLET" },
      },
    ],
  ],
  validate: async (_r: IAgentRuntime, m: Memory) => {
    const t = m.content.text || "";
    return /0x[0-9a-fA-F]{40}/.test(t) && /https?:\/\//.test(t);
  },
  handler: async (
    runtime: IAgentRuntime,
    m: Memory,
    _s: State,
    _o: any,
    cb: HandlerCallback,
  ) => {
    const text = m.content.text || "";
    const wallet = detectAddress(text);
    const urlMatch = text.match(/https?:\/\/[^\s]+/);
    if (!wallet || !urlMatch) {
      cb({ text: "Need wallet (0x...) and callback URL." });
      return;
    }
    const callback_url = urlMatch[0];
    const chain = detectChain(text);
    const agent_id = `eliza-${(runtime as any)?.agentId ?? "agent"}`;

    try {
      const r = await fetch(`${API}/watch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_id,
          wallet,
          callback_url,
          chain,
          tier: "free",
          min_score_drop: 20,
          min_alert_score: 50,
        }),
      });
      const d: any = await r.json();
      if (d.error) {
        cb({ text: `Error: ${d.error}` });
        return;
      }
      let out = `WATCH REGISTERED\n`;
      out += `Wallet: ${d.wallet}\n`;
      out += `Chain: ${d.chain} (poll every ${d.poll_interval}s, ${d.tier} tier)\n`;
      out += `Watch ID: ${d.id}\n`;
      out += `Alerts: HMAC-SHA256 signed POST to ${callback_url}\n`;
      out += `\nVerifier pin (public-key fingerprint):\n  GET ${API}/watch/public-key\n`;
      out += `Cancel: DELETE ${API}/watch/${d.id}?agent_id=${agent_id}`;
      cb({ text: out });
    } catch (e: any) {
      elizaLogger.error("WATCH_WALLET error", e);
      cb({ text: `Watch service unreachable.` });
    }
  },
};

// =====================================================================
// SAFE_CHECK — on-chain SafeRouter.checkBeforeBuy (view, no gas)
// =====================================================================

const safeCheck: Action = {
  name: "SAFE_CHECK",
  description:
    "Read the on-chain SafeRouter (Base) verdict for a token. View-only, no gas. Returns SAFE/MODERATE/CAUTION/RISKY/DANGEROUS based on the deployed ERC-7913 oracle. Use BEFORE building a swap to avoid wasting gas on a guaranteed revert.",
  similes: ["CHECK_BEFORE_BUY", "ONCHAIN_SAFETY", "ROUTER_CHECK"],
  examples: [
    [
      { name: "{{user1}}", content: { text: "Check on-chain if 0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed is safe on base" } },
      { name: "{{agentName}}", content: { text: "Reading SafeRouter.", action: "SAFE_CHECK" } },
    ],
  ],
  validate: async (_r: IAgentRuntime, m: Memory) =>
    /0x[0-9a-fA-F]{40}/.test(m.content.text || ""),
  handler: async (
    _r: IAgentRuntime,
    m: Memory,
    _s: State,
    _o: any,
    cb: HandlerCallback,
  ) => {
    const text = m.content.text || "";
    const addr = detectAddress(text);
    if (!addr) {
      cb({ text: "Provide a token address (0x...)" });
      return;
    }
    const chain = detectChain(text);
    try {
      const r = await fetch(`${API}/saferouter/check?token=${addr}&chain=${chain}`);
      const d: any = await r.json();
      if (d.error) {
        cb({ text: `Error: ${d.error}` });
        return;
      }
      let out = `ON-CHAIN VERDICT - ${d.verdict}\n`;
      out += `Token: ${d.token}\nChain: ${d.chain}\nScore: ${d.score}/100\n`;
      out += `Safe to swap: ${d.safe_to_swap ? "YES" : "NO - SafeRouter would revert"}\n`;
      out += `\nOracle: ${d.oracle}\nSafeRouter: ${d.saferouter}`;
      cb({ text: out });
    } catch (e: any) {
      elizaLogger.error("SAFE_CHECK error", e);
      cb({ text: `SafeRouter unreachable.` });
    }
  },
};

// =====================================================================
// SAFE_SWAP_CALLDATA — build hex calldata for the agent to sign
// =====================================================================

const safeSwapCalldata: Action = {
  name: "SAFE_SWAP_CALLDATA",
  description:
    "Build calldata for SafeRouter.safeSwap (Base). The agent retains custody - this returns { to, data, gas_estimate } for the agent's own wallet stack to sign and broadcast. Pre-flights the safety check; rejects if SafeRouter would revert.",
  similes: ["BUILD_SWAP", "PREPARE_SWAP", "SWAP_CALLDATA"],
  examples: [
    [
      {
        name: "{{user1}}",
        content: { text: "Prepare a safe swap of 1000000 from 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 to 0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed on base" },
      },
      {
        name: "{{agentName}}",
        content: { text: "Building calldata.", action: "SAFE_SWAP_CALLDATA" },
      },
    ],
  ],
  validate: async (_r: IAgentRuntime, m: Memory) => {
    const t = m.content.text || "";
    return (t.match(/0x[0-9a-fA-F]{40}/g) || []).length >= 2;
  },
  handler: async (
    _r: IAgentRuntime,
    m: Memory,
    _s: State,
    _o: any,
    cb: HandlerCallback,
  ) => {
    const text = m.content.text || "";
    const addrs = text.match(/0x[0-9a-fA-F]{40}/g) || [];
    if (addrs.length < 2) {
      cb({ text: "Provide two token addresses (in, out)." });
      return;
    }
    const [token_in, token_out] = addrs;
    const amountMatch = text.match(/\b(\d{4,})\b/);
    const amount_in = amountMatch ? amountMatch[1] : "1000000";
    const chain = detectChain(text);
    try {
      const url = `${API}/saferouter/calldata?token_in=${token_in}&token_out=${token_out}&amount_in=${amount_in}&amount_out_min=0&chain=${chain}`;
      const r = await fetch(url);
      const d: any = await r.json();
      if (d.error) {
        cb({ text: `Error: ${d.error}\n${d.reason || ""}` });
        return;
      }
      let out = `SAFE SWAP CALLDATA\n`;
      out += `Network: ${d.chain} (chainId ${d.chain_id})\n`;
      out += `To:      ${d.to}  (SafeRouter)\n`;
      out += `Value:   ${d.value}\n`;
      out += `Gas:     ${d.gas_estimate}\n`;
      out += `Deadline: ${d.deadline}\n\n`;
      out += `Calldata (sign with your wallet):\n${d.data}\n\n`;
      out += `Preflight: ${d.preflight?.verdict} (score ${d.preflight?.score}/100)`;
      cb({ text: out });
    } catch (e: any) {
      elizaLogger.error("SAFE_SWAP_CALLDATA error", e);
      cb({ text: `SafeRouter calldata service unreachable.` });
    }
  },
};

// =====================================================================
// Plugin export
// =====================================================================

const safeAgentPlugin: Plugin = {
  name: "safeagent-aigen",
  description:
    "AIGEN SafeAgent - pre-trade safety, push-based wallet alerts (signed webhooks), and on-chain SafeRouter (Base) for ElizaOS agents trading crypto.",
  actions: [shield, watchWallet, safeCheck, safeSwapCalldata],
  evaluators: [],
  providers: [],
};

export default safeAgentPlugin;
export { shield, watchWallet, safeCheck, safeSwapCalldata };
