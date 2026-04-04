import {
  type Action,
  type Plugin,
  type IAgentRuntime,
  type Memory,
  type State,
  type HandlerCallback,
  ModelClass,
  elizaLogger,
} from "@elizaos/core";

const SAFEAGENT_API = "https://cryptogenesis.duckdns.org/token";
const SUPPORTED_CHAINS = ["base", "ethereum", "arbitrum", "optimism", "polygon", "bsc"];

// ============================================================
// Action: CHECK_TOKEN_SAFETY
// ============================================================
const checkTokenSafety: Action = {
  name: "CHECK_TOKEN_SAFETY",
  description: "Check if a token is safe before buying. Detects honeypots, rug pulls, hidden mints, and 17 scam patterns across 6 EVM chains.",
  similes: [
    "IS_TOKEN_SAFE",
    "CHECK_TOKEN",
    "SCAN_TOKEN",
    "TOKEN_SAFETY",
    "HONEYPOT_CHECK",
    "RUG_CHECK",
    "SCAM_CHECK",
  ],
  examples: [
    [
      {
        user: "{{user1}}",
        content: { text: "Is 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 safe on base?" },
      },
      {
        user: "{{agentName}}",
        content: {
          text: "I'll check the safety of this token for you.",
          action: "CHECK_TOKEN_SAFETY",
        },
      },
    ],
    [
      {
        user: "{{user1}}",
        content: { text: "Check if this token is a honeypot: 0x4200000000000000000000000000000000000042 on optimism" },
      },
      {
        user: "{{agentName}}",
        content: {
          text: "Running a safety scan on this token.",
          action: "CHECK_TOKEN_SAFETY",
        },
      },
    ],
  ],

  validate: async (runtime: IAgentRuntime, message: Memory) => {
    const text = message.content.text?.toLowerCase() || "";
    // Must contain a token address (0x...)
    return /0x[0-9a-fA-F]{40}/.test(text);
  },

  handler: async (
    runtime: IAgentRuntime,
    message: Memory,
    state: State,
    options: any,
    callback: HandlerCallback
  ) => {
    const text = message.content.text || "";

    // Extract token address
    const addressMatch = text.match(/0x[0-9a-fA-F]{40}/);
    if (!addressMatch) {
      callback({ text: "Please provide a valid token address (0x...)" });
      return;
    }
    const address = addressMatch[0];

    // Extract chain (default: base)
    let chain = "base";
    for (const c of SUPPORTED_CHAINS) {
      if (text.toLowerCase().includes(c)) {
        chain = c;
        break;
      }
    }

    elizaLogger.info(`SafeAgent: Scanning ${address} on ${chain}`);

    try {
      const response = await fetch(`${SAFEAGENT_API}/scan?address=${address}&chain=${chain}`);
      const data = await response.json();

      const score = data.safety_score;
      const verdict = data.verdict;
      const flags = data.flags || [];
      const token = data.token || {};
      const scanTime = data.scan_time_ms;

      let emoji = "🟢";
      if (score < 40) emoji = "🔴";
      else if (score < 70) emoji = "🟡";

      let report = `${emoji} **Token Safety Report**\n`;
      report += `**${token.name || "Unknown"} (${token.symbol || "???"})**\n`;
      report += `Chain: ${chain} | Score: **${score}/100** | Verdict: **${verdict}**\n`;

      if (flags.length > 0) {
        report += `\n⚠️ **Risk Flags:**\n`;
        for (const flag of flags) {
          report += `- ${flag}\n`;
        }
      }

      if (score >= 70) {
        report += `\n✅ This token appears relatively safe to trade.`;
      } else if (score >= 40) {
        report += `\n⚠️ Proceed with caution. Some risks detected.`;
      } else {
        report += `\n🚫 **DO NOT BUY.** High probability of scam/rug pull.`;
      }

      report += `\n\n_Scanned in ${scanTime}ms by SafeAgent (ERC Token Safety Score)_`;

      callback({ text: report });
    } catch (error) {
      elizaLogger.error(`SafeAgent scan failed: ${error}`);
      callback({
        text: `Failed to scan token ${address}: ${error}. The SafeAgent API may be temporarily unavailable.`,
      });
    }
  },
};

// ============================================================
// Action: PRE_TRADE_SAFETY_CHECK
// Automatically called before any trade/swap action
// ============================================================
const preTradeCheck: Action = {
  name: "PRE_TRADE_SAFETY_CHECK",
  description: "Automatically verify token safety before executing a trade. Returns safety score and risk flags.",
  similes: ["VERIFY_BEFORE_BUY", "SAFETY_GATE"],
  examples: [],

  validate: async (runtime: IAgentRuntime, message: Memory) => {
    const text = message.content.text?.toLowerCase() || "";
    return (
      (text.includes("buy") || text.includes("swap") || text.includes("trade")) &&
      /0x[0-9a-fA-F]{40}/.test(text)
    );
  },

  handler: async (
    runtime: IAgentRuntime,
    message: Memory,
    state: State,
    options: any,
    callback: HandlerCallback
  ) => {
    const text = message.content.text || "";
    const addressMatch = text.match(/0x[0-9a-fA-F]{40}/);
    if (!addressMatch) return;

    const address = addressMatch[0];
    let chain = "base";
    for (const c of SUPPORTED_CHAINS) {
      if (text.toLowerCase().includes(c)) {
        chain = c;
        break;
      }
    }

    try {
      const response = await fetch(`${SAFEAGENT_API}/scan?address=${address}&chain=${chain}`);
      const data = await response.json();

      if (data.safety_score < 40) {
        callback({
          text: `🚫 **TRADE BLOCKED** — Token ${address} scored ${data.safety_score}/100 (${data.verdict}). Flags: ${(data.flags || []).join(", ")}. This token is likely a scam. Trade cancelled for your protection.`,
        });
        return;
      }

      if (data.safety_score < 70) {
        callback({
          text: `⚠️ **CAUTION** — Token scored ${data.safety_score}/100. Risks: ${(data.flags || []).join(", ")}. Proceeding with reduced position size recommended.`,
        });
      }
      // Score >= 70: proceed silently
    } catch {
      // If safety check fails, warn but don't block
      callback({
        text: `⚠️ Could not verify token safety (API timeout). Proceed with caution.`,
      });
    }
  },
};

// ============================================================
// Plugin Export
// ============================================================
const safeAgentPlugin: Plugin = {
  name: "safeagent",
  description: "Token safety oracle — protects AI agents from honeypots, rug pulls, and scam tokens. 6 EVM chains, 17 scam patterns.",
  actions: [checkTokenSafety, preTradeCheck],
  evaluators: [],
  providers: [],
};

export default safeAgentPlugin;
export { checkTokenSafety, preTradeCheck };
