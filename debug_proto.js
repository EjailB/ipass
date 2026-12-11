// debug_proto.js — print which jb_proto.h lines the prototype regex
// does and does not capture. Run: node debug_proto.js
const fs = require('fs');
const proto = fs.readFileSync('jb_proto.h', 'utf8')
  .replace(/\r/g, '')
  .replace(/\/\*[\s\S]*?\*\//g, '')
  .replace(/\/\/[^\n]*/g, '');
const lines = proto.split('\n');
const re = /^\s*(?:static\s+inline\s+)?[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;{]*\)\s*;$/gm;
const got = new Set();
let m;
while ((m = re.exec(proto))) got.add(m[1]);
console.log('captured:', got.size, [...got].join(', '));
console.log('--- lines containing "(" + ");" not captured:');
for (const l of lines) {
  if (!/\w\s*\(/.test(l)) continue;
  if (/\)\s*;/.test(l) && !/^\s*(return|if|while|switch)/.test(l)) {
    const name = (l.match(/\b(\w+)\s*\(/) || [])[1];
    if (name && !got.has(name)) console.log('MISS:', JSON.stringify(l));
  }
}
