// Fastest Log Secret Redactor: Mask PII & Keys
//
// Semantics are exactly the brief's three sequential whole-text regex
// replaces, in order: keys, then emails, then cards. The speed comes from
// how the text is held, not from changing what matches:
//
// * The file is read and written as latin1, so each byte is one character
//   and every non-ASCII byte round-trips unchanged. That is safe here
//   because all three patterns name only ASCII characters, and every byte
//   of a multi-byte UTF-8 character is >= 0x80: never a key/email character
//   and never a \w character, exactly as the decoded character behaves.
//   So matches land on the same bytes as on the decoded text, while the
//   string stays one-byte (faster regex scans) and no UTF-8 decode/encode
//   pass is paid. Writing back as latin1 (not UTF-8) keeps bytes identical.
// * Cheap substring pre-checks skip a pass that cannot match: every key
//   prefix (sk_, pk_, mfk_) contains "k_", every email contains "@", and
//   every card contains four digits in a row. When the trigger is present
//   the check stops at its first occurrence, so it costs almost nothing;
//   when it is absent it saves a full regex scan.
// * The card pattern is written unrolled instead of (?:\d{4}[- ]?){3}\d{4}.
//   The two match the same text: after each group of four digits the next
//   character decides the gap uniquely (a "-" or space can only be the gap,
//   a digit means the gap is empty), so there is no parse to backtrack over.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';

const KEYS = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAILS = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARDS = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;
const FOUR_DIGITS = /\d{4}/;

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

let inputName = null;
try {
  for (const name of readdirSync(inDir)) {
    if (name.endsWith('.in')) { inputName = name; break; }
  }
} catch { /* no input dir: fall back to stdin */ }

let text = inputName
  ? readFileSync(inDir + '/' + inputName, 'latin1')
  : readFileSync(0, 'latin1');

if (text.includes('k_')) text = text.replace(KEYS, '[KEY]');
if (text.includes('@')) text = text.replace(EMAILS, '[EMAIL]');
if (FOUR_DIGITS.test(text)) text = text.replace(CARDS, '[CARD]');

if (inputName) writeFileSync(outDir + '/' + inputName.slice(0, -3) + '.out', text, 'latin1');
else writeFileSync(1, text, 'latin1');
