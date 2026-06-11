import hljs from 'highlight.js/lib/common';
// Extra languages not in the common build
import elixir from 'highlight.js/lib/languages/elixir';
import erlang from 'highlight.js/lib/languages/erlang';
import erlangRepl from 'highlight.js/lib/languages/erlang-repl';
import { hljsDefineZig } from './zig.js';

hljs.registerLanguage('elixir', elixir);
hljs.registerLanguage('erlang', erlang);
hljs.registerLanguage('erlang-repl', erlangRepl);
hljs.registerLanguage('zig', hljsDefineZig);
window.hljs = hljs;
