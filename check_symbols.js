// check_symbols.js — extern vs definition cross-check against
// jb_proto.h. Run: node check_symbols.js
const fs = require('fs');
const path = require('path');
const dir = '.';

// libc mirrors: the freestanding loader links with -nostdlib and defines
// these itself (inmem_loader.c). Their prototypes come from the real libc
// headers the app build also uses, so they are never declared in jb_proto.h.
// Keeping the list tiny is the point: anything else defined here must still
// be declared in the contract header.
const LIBC_MIRRORS = new Set([
  'memcpy', 'memset', 'memcmp', 'memmove', 'strlen', 'strcmp', 'strncmp',
]);

// toolchain symbols: defined by the freestanding loader because ld64
// references them implicitly (no dyld in the host-side blob).
const TOOLCHAIN_SYMBOLS = new Set(['dyld_stub_binder']);

// strip attributes so `__attribute__((naked, noreturn)) void f(void)` is
// still recognised as a definition of f.
function norm(s) {
  return s.replace(/\r/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '')
    .replace(/__attribute__\s*\(\([\s\S]*?\)\)/g, ' ')
    .replace(/[ \t]+$/gm, '');
}

const proto = norm(fs.readFileSync(path.join(dir, 'jb_proto.h'), 'utf8'));

// prototypes: type name(args);
const declared = new Set();
const re = /^\s*(?:static\s+inline\s+)?[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;{]*\)\s*;$/gm;
let m;
while ((m = re.exec(proto))) declared.add(m[1]);

// definitions in .c files: line-leading type + name + '(' with '{' or
// next-line '{' — exclude statics (file-local, no header needed)
const defined = new Map(); // name -> file
const statics = new Set();
for (const f of fs.readdirSync(dir).filter(x => /\.(c|m)$/.test(x))) {
  const s = norm(fs.readFileSync(path.join(dir, f), 'utf8'));
  const dre = /^\s*((?:static|extern)\s+)?[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;{]*\)\s*(?:\{)?\s*$/gm;
  let d;
  while ((d = dre.exec(s))) {
    const name = d[2];
    if (/\b(if|while|for|switch|return|sizeof)\b/.test(name)) continue;
    if (d[1] && /static/.test(d[1])) statics.add(name);
    else if (!defined.has(name)) defined.set(name, f);
  }
}

let bad = 0;
// declared but never defined (and not extern-declared elsewhere)
const externDecl = new Set();
for (const f of fs.readdirSync(dir).filter(x => /\.(c|m)$/.test(x))) {
  const s = fs.readFileSync(path.join(dir, f), 'utf8');
  let e; const ere = /^\s*extern\s+[\w\s\*]*?\b(\w+)\s*\(/gm;
  while ((e = ere.exec(s))) externDecl.add(e[1]);
}
for (const name of [...declared].sort()) {
  if (!defined.has(name) && !externDecl.has(name)) {
    bad++;
    console.log(`FAIL declared-not-defined: ${name}`);
  }
}
// defined non-static but never declared in header nor extern anywhere
for (const [name, f] of [...defined].sort()) {
  if (LIBC_MIRRORS.has(name) || TOOLCHAIN_SYMBOLS.has(name)) continue;
  if (!declared.has(name) && !externDecl.has(name) && !statics.has(name)) {
    bad++;
    console.log(`FAIL defined-not-declared: ${name} (${f})`);
  }
}
console.log(`declared=${declared.size} defined-nonstatic=${defined.size}`);
console.log(bad ? `RESULT: ${bad} symbol problem(s)` : 'RESULT: symbols consistent');
