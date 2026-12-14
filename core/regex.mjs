// JavaScript's \b is ASCII-only, so it never matches around Arabic letters.
// Rewrite each \b into a Unicode-aware boundary. Python's re already does this,
// which is why the same pattern strings behave the same on both sides.
const W = '\\p{L}\\p{N}';
export function compilePattern(src) {
  let out = '';
  for (let i = 0; i < src.length; i++) {
    if (src[i] === '\\' && src[i + 1] === 'b') {
      const prev = i === 0 ? '' : src[i - 1];
      const leading = !(prev === ')' || /[\p{L}\p{N}_]/u.test(prev));
      out += leading ? `(?:^|(?<=[^${W}]))` : `(?:$|(?=[^${W}]))`;
      i++;
    } else {
      out += src[i];
    }
  }
  return new RegExp(out, 'u');
}
