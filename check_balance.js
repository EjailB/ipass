// check_balance.js — static balance checker: braces/parens after
// stripping comments and string literals. Run: node check_balance.js
const fs = require('fs');
const path = require('path');
const dir = process.argv[2] || '.';
let bad = 0;
for (const f of fs.readdirSync(dir).filter(x => /\.(c|h|m)$/.test(x))) {
  let s = fs.readFileSync(path.join(dir, f), 'utf8');
  s = s.replace(/\/\*[\s\S]*?\*\//g, '')
       .replace(/\/\/[^\n]*/g, '')
       .replace(/"(\\.|[^"\\])*"/g, '""')
       .replace(/'(\\.|[^'\\])*'/g, "''");
  let b = 0, p = 0, line = 1;
  const negB = [], negP = [];
  for (const ch of s) {
    if (ch === '\n') line++;
    if (ch === '{') b++;
    if (ch === '}') { b--; if (b < 0) negB.push(line); }
    if (ch === '(') p++;
    if (ch === ')') { p--; if (p < 0) negP.push(line); }
  }
  const ok = b === 0 && p === 0 && !negB.length && !negP.length;
  if (!ok) bad++;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${f} braces=${b} parens=${p}` +
              (negB.length ? ' negB@' + negB.join(',') : '') +
              (negP.length ? ' negP@' + negP.join(',') : ''));
}
// #if/#endif balance
for (const f of fs.readdirSync(dir).filter(x => /\.(c|h)$/.test(x))) {
  const s = fs.readFileSync(path.join(dir, f), 'utf8');
  const ifs = (s.match(/^\s*#\s*(if|ifdef|ifndef)\b/gm) || []).length;
  const endifs = (s.match(/^\s*#\s*endif\b/gm) || []).length;
  if (ifs !== endifs) { bad++; console.log(`FAIL ${f} #if=${ifs} #endif=${endifs}`); }
}
console.log(bad ? `RESULT: ${bad} problem file(s)` : 'RESULT: all balanced');
