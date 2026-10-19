import { describe, expect, test } from 'bun:test';
import { handleTelegram, type TelegramContext } from '../src/telegram/bot';
import { defaultConfig } from '../src/config/schema';

function ctx(rotated: string[]): TelegramContext {
  const cfg = { ...defaultConfig(), telegramBotToken: 'T', telegramUserID: '42' };
  return {
    cfg,
    secrets: { securePath: 'oldpath', rotatedAt: 'x' } as any,
    origin: 'https://w.example',
    subTokens: [],
    rotateSecurePath: async () => { rotated.push('newpath'); return 'newpath'; },
  };
}

function update(fromID: number, chatID: number, text: string): Request {
  return new Request('https://w.example/oldpath/telegram', {
    method: 'POST',
    body: JSON.stringify({ message: { message_id: 1, from: { id: fromID }, chat: { id: chatID }, text } }),
  });
}

async function capture(fn: () => Promise<unknown>): Promise<{ url: string; body: any }[]> {
  const calls: { url: string; body: any }[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    calls.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : null });
    return new Response('{"ok":true}');
  }) as typeof fetch;
  try { await fn(); } finally { globalThis.fetch = orig; }
  return calls;
}

describe('worker telegram bot', () => {
  test('the secure path is never sent into a group, even by the owner', async () => {
    const calls = await capture(() => handleTelegram(update(42, -100123, '/panel'), ctx([])));
    expect(calls.length).toBe(0);
  });

  test('strangers get nothing', async () => {
    const calls = await capture(() => handleTelegram(update(7, 7, '/panel'), ctx([])));
    expect(calls.length).toBe(0);
  });

  test('/rotate moves the webhook to the new secure path', async () => {
    const rotated: string[] = [];
    const calls = await capture(() => handleTelegram(update(42, 42, '/rotate'), ctx(rotated)));
    expect(rotated).toEqual(['newpath']);
    const hook = calls.find((c) => c.url.endsWith('/setWebhook'));
    expect(hook?.body.url).toBe('https://w.example/newpath/telegram');
    const msg = calls.find((c) => c.url.endsWith('/sendMessage'));
    expect(msg?.body.text).toContain('/newpath/panel');
    expect(msg?.body.text).not.toContain('Could not move');
  });
});
