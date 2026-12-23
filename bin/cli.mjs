#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { inspectScamText } from '../src/detector.mjs';

const args = process.argv.slice(2);
const asJson = args.includes('--json');
const textArg = args.filter((a) => a !== '--json').join(' ').trim();

let input = textArg;
if (!input && !process.stdin.isTTY) {
  input = readFileSync(0, 'utf8');
}

if (!input) {
  console.error('Usage: scam-message-patterns [--json] "suspicious SMS or email text"');
  process.exit(1);
}

const result = inspectScamText(input);
if (asJson) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(`Risk: ${result.risk_level.toUpperCase()} (score ${result.score}/100)`);
  if (result.matches.length === 0) {
    console.log('No known red-flag patterns matched. Still verify independently if unsure.');
  } else {
    for (const m of result.matches) {
      console.log(`- [${m.severity.toUpperCase()}] ${m.pattern_id} (${m.category}): ${m.plain_explanation}`);
      console.log(`  Safe action: ${m.safe_action}`);
    }
  }
  console.log('Free browser checker (no signup, runs locally): https://surewell.app/tools/scam-checker');
}

process.exit(result.risk_level === 'high' ? 2 : 0);
