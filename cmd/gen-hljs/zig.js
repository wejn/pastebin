// highlight.js grammar for Zig — not yet in the upstream hljs package.
// To regenerate highlight.min.js: cd cmd/gen-hljs && npm ci && npm run build
export function hljsDefineZig(hljs) {
  const KEYWORDS = {
    keyword: 'addrspace align allowzero and anyframe anytype asm async await ' +
      'break callconv catch comptime const continue defer else enum errdefer ' +
      'error export extern fn for if inline linksection noalias nosuspend ' +
      'noinline opaque or orelse packed pub resume return struct suspend ' +
      'switch test threadlocal try union unreachable usingnamespace var volatile while',
    type: 'bool void noreturn type anyerror anyopaque ' +
      'i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize ' +
      'f16 f32 f64 f80 f128 c_char c_short c_ushort c_int c_uint c_long ' +
      'c_ulong c_longlong c_ulonglong c_longdouble',
    literal: 'true false null undefined',
  };
  return {
    name: 'Zig',
    aliases: ['zig'],
    keywords: KEYWORDS,
    contains: [
      hljs.C_LINE_COMMENT_MODE,
      hljs.QUOTE_STRING_MODE,
      // multiline string: each line starts with \\
      { className: 'string', begin: /\\\\/, end: /$/ },
      // char literal
      { className: 'string', begin: /'/, end: /'/, illegal: /\n/ },
      // builtin functions: @import, @as, @intCast, etc.
      { className: 'built_in', begin: /@[a-zA-Z_][a-zA-Z0-9_]*/ },
      hljs.C_NUMBER_MODE,
    ],
  };
}
