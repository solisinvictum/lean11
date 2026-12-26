#!/usr/bin/env python3
"""Restores wimlib's prefetchw() calls in c2rust output (HL-313).

c2rust drops __builtin_prefetch and leaves its argument as an unused pointer expression statement
(`p.offset(i) as *mut u32_0;`): the LCP-interval and binary-tree match finders then run without
their prefetches (LZMS about 20 % slower than wimlib's C build). Such a statement is turned into
`crate::prefetchw(<expr>);`. A prefetch does not change any result, only the speed.
usage: fix_prefetch.py <file.rs>...   (rewrites in place, idempotent)
"""
import re
import sys

START = re.compile(r'^(\s*)(\(&raw (mut|const) |[A-Za-z_][A-Za-z0-9_]*\.offset\()')
END = re.compile(r'\s+as \*(mut|const) [A-Za-z0-9_\[\]; ]+;\s*$')


def top_level_assign(s):
    depth = 0
    for i, ch in enumerate(s):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif ch == '=' and depth == 0:
            prev, nxt = s[i - 1] if i else '', s[i + 1] if i + 1 < len(s) else ''
            if prev not in '=!<>' and nxt != '=':
                return True
    return False


def fix(text):
    lines = text.split('\n')
    out, i, n = [], 0, 0
    while i < len(lines):
        m = START.match(lines[i])
        prev = next((l.strip() for l in reversed(out) if l.strip()), '')
        if m and prev.endswith((';', '{', '}')):
            j = i
            while j < len(lines) and not lines[j].rstrip().endswith(';') and j - i < 20:
                j += 1
            stmt = '\n'.join(lines[i:j + 1])
            if j < len(lines) and END.search(stmt) and not top_level_assign(stmt.rstrip().rstrip(';')):
                expr = END.sub('', stmt).strip()
                out.append(f'{m.group(1)}crate::prefetchw({expr});')
                n += 1
                i = j + 1
                continue
        out.append(lines[i])
        i += 1
    return '\n'.join(out), n


for path in sys.argv[1:]:
    text = open(path).read()
    new, n = fix(text)
    if new != text:
        open(path, 'w').write(new)
    print(f'{path}: {n} prefetches restored')
