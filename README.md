# @elizaos/plugin-safeagent

Token safety oracle for ElizaOS agents. Prevents buying honeypots, rug pulls, and scam tokens.

## Install

```bash
npm install CryptoGenesisSecurity/erc-token-safety-score
```

## Usage

```typescript
import safeAgentPlugin from "@elizaos/plugin-safeagent";

const agent = new AgentRuntime({
  plugins: [safeAgentPlugin],
  // ...
});
```

## Actions

### CHECK_TOKEN_SAFETY
Triggered when a user asks about token safety:
- "Is 0x... safe on base?"
- "Check this token for honeypots"
- "Scan 0x... on ethereum"

### PRE_TRADE_SAFETY_CHECK
Automatically blocks trades on dangerous tokens (score < 40) and warns on risky ones (score < 70).

## Detection
- Honeypot simulation (real DEX swap test)
- 17 scam pattern checks
- LP lock verification
- Owner analysis
- 6 chains: Base, Ethereum, Arbitrum, Optimism, Polygon, BSC

## Standard
Implements [ERC Token Safety Score](https://github.com/CryptoGenesisSecurity/erc-token-safety-score).
