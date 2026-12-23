# Consumer Scam Message Red-Flag Patterns (MIT Dataset & Local CLI)

A zero-dependency, 100% offline JSON/CSV dataset and Node.js CLI cataloging **20 high-signal consumer SMS, email, and phone-script scam red flags** — covering fake postal/toll smishing, bank "safe account" impersonation, grandparent new-number emergencies, gift card / crypto ATM demands, OTP theft, remote-access tech support, and secrecy/urgency coercion.

Built to power plain-language consumer education tools without ever sending suspicious personal messages to third-party servers.

## Free Browser Checker (No Login, Runs 100% Locally)
Try the interactive browser version directly (no account, no data upload):
- **Surewell Free Senior Scam Checker:** [https://surewell.app/tools/scam-checker](https://surewell.app/tools/scam-checker)
- **Surewell Daily Family Check-In App:** [https://surewell.app](https://surewell.app)

## Quick Start (Zero Dependencies, Node >= 18)

```bash
node bin/cli.mjs "USPS: Incomplete address. Pay redelivery fee at https://bit.ly/example within 24 hours."
```

JSON output (exits `2` on `high` risk, `0` otherwise):

```bash
node bin/cli.mjs --json "Hi Grandma, this is my new number. Don't tell mom, send a gift card."
```

Programmatic ESM usage:

```js
import { inspectScamText } from './src/detector.mjs';

const report = inspectScamText('Bank security fraud department: move your money to a safe account.');
console.log(report.risk_level, report.matches);
```

## Dataset Files
- `data/scam_patterns.json` — full rule definitions with regex, category, channel, severity, weight, plain-language explanation, and safe action.
- `data/scam_patterns.csv` — flat tabular export for spreadsheets, Jupyter, and Kaggle analysis.

## Disclaimer
Heuristic pattern detection helps highlight common fraud red flags for education, but scammers evolve quickly. A `low` score never guarantees a message is legitimate — always verify independently using official phone numbers or apps.

## License
MIT © 2026 Leon Varga
