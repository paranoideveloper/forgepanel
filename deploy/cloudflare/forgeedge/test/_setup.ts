// `cloudflare:sockets` is a workerd built-in, externalized in the real bundle
// and provided by the runtime. It is not resolvable under `bun test`, so any
// test that transitively imports the data-path modules needs a stub. The stub's
// connect() throws, unless a test installs a scripted dialer on
// `globalThis.__testConnect` (see test/outbound_fallback.test.ts) and removes it
// afterwards. No test opens a real outbound socket.
import { plugin } from 'bun';

plugin({
  name: 'cloudflare-sockets-stub',
  setup(build) {
    build.module('cloudflare:sockets', () => ({
      loader: 'object',
      exports: {
        connect(address: unknown, options: unknown) {
          const dial = (globalThis as { __testConnect?: (a: unknown, o: unknown) => unknown }).__testConnect;
          if (dial) return dial(address, options);
          throw new Error('cloudflare:sockets is not available under bun test');
        },
      },
    }));
  },
});
