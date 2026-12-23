import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PATTERNS = JSON.parse(readFileSync(join(__dirname, '../data/scam_patterns.json'), 'utf8'));

/**
 * Evaluates a text message locally against documented consumer scam red flags.
 * Zero network calls, zero telemetry, zero message storage.
 *
 * @param {string} message
 * @returns {{ risk_level: 'low'|'medium'|'high', score: number, matches: Array<{pattern_id: string, category: string, severity: string, matched: string, plain_explanation: string, safe_action: string}> }}
 */
export function inspectScamText(message) {
  if (typeof message !== 'string' || !message.trim()) {
    return { risk_level: 'low', score: 0, matches: [] };
  }
  const normalized = message.replace(/\s+/g, ' ').trim();
  const matches = [];
  let score = 0;

  for (const rule of PATTERNS) {
    const re = new RegExp(rule.regex, 'i');
    const hit = re.exec(normalized);
    if (hit) {
      score += rule.weight;
      matches.push({
        pattern_id: rule.pattern_id,
        category: rule.category,
        severity: rule.severity,
        matched: hit[0],
        plain_explanation: rule.plain_explanation,
        safe_action: rule.safe_action,
      });
    }
  }

  score = Math.min(100, score);
  const risk_level = score >= 45 ? 'high' : score >= 25 ? 'medium' : 'low';
  return { risk_level, score, matches };
}

export function listPatterns() {
  return PATTERNS.map(({ pattern_id, category, channel, severity, weight, plain_explanation, safe_action }) => ({
    pattern_id,
    category,
    channel,
    severity,
    weight,
    plain_explanation,
    safe_action,
  }));
}
