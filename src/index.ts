import {
  type Action, type Plugin, type IAgentRuntime, type Memory,
  type State, type HandlerCallback, elizaLogger,
} from "@elizaos/core";

const API = "https://cryptogenesis.duckdns.org/token";

const shield: Action = {
  name: "SHIELD",
  description: "THE FIREWALL — Run EVERY crypto action through Shield first. Checks safety, simulates honeypot, returns GO/BLOCK. Without Shield, agent might lose everything.",
  similes: ["SAFE_CHECK", "CHECK_TOKEN", "IS_SAFE", "HONEYPOT_CHECK", "BEFORE_BUY", "BEFORE_TRADE"],
  examples: [
    [
      { user: "{{user1}}", content: { text: "Buy 0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed on base" } },
      { user: "{{agentName}}", content: { text: "Running Shield check first.", action: "SHIELD" } },
    ],
  ],
  validate: async (_r: IAgentRuntime, m: Memory) => /0x[0-9a-fA-F]{40}/.test(m.content.text || ""),
  handler: async (_r: IAgentRuntime, m: Memory, _s: State, _o: any, cb: HandlerCallback) => {
    const text = m.content.text || "";
    const addr = text.match(/0x[0-9a-fA-F]{40}/)?.[0];
    if (!addr) { cb({ text: "Provide a token address (0x...)" }); return; }

    const chain = ["ethereum","arbitrum","optimism","polygon","bsc"].find(c => text.toLowerCase().includes(c)) || "base";

    try {
      // Safety check
      const safety = await fetch(`${API}/scan?address=${addr}&chain=${chain}`);
      const sd = await safety.json();
      const score = sd.safety_score ?? 0;

      // Honeypot simulation
      const hp = await fetch(`${API}/honeypot?address=${addr}&chain=${chain}`);
      const hd = await hp.json();

      let report = `🛡️ **SHIELD — ${sd.token?.name || "?"} (${sd.token?.symbol || "?"})**\n`;
      report += `Safety: **${score}/100** — ${sd.verdict}\n`;

      if (hd.simulated) {
        if (hd.honeypot) {
          report += `🚫 **HONEYPOT — CANNOT SELL.** Trade BLOCKED.\n`;
          cb({ text: report }); return;
        }
        report += `✅ Sell verified — tax: ${hd.total_tax_pct}%\n`;
      }

      if (score >= 70) report += `\n**DECISION: ✅ GO**`;
      else if (score >= 40) report += `\n**DECISION: ⚠️ CAUTION** — reduce position`;
      else report += `\n**DECISION: ❌ BLOCKED** — likely scam`;

      cb({ text: report });
    } catch (e) {
      cb({ text: `⚠️ Shield error. Proceed with caution.` });
    }
  },
};

const safeAgentPlugin: Plugin = {
  name: "safeagent-shield",
  description: "SafeAgent Shield — firewall between AI agents and the blockchain. GO/BLOCK on every crypto action.",
  actions: [shield],
  evaluators: [],
  providers: [],
};

export default safeAgentPlugin;
