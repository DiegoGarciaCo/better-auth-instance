// Texting sign-in codes.

export interface Texter {
  send(to: string, body: string): Promise<void>;
}

/** Twilio's Messages API (form-encoded, basic auth). */
export class Twilio implements Texter {
  constructor(private sid: string, private token: string, private from: string, private apiUrl = "https://api.twilio.com") {}

  async send(to: string, body: string): Promise<void> {
    const form = new URLSearchParams({ To: to, From: this.from, Body: body });
    const res = await fetch(`${this.apiUrl}/2010-04-01/Accounts/${this.sid}/Messages.json`, {
      method: "POST",
      headers: {
        Authorization: "Basic " + Buffer.from(`${this.sid}:${this.token}`).toString("base64"),
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form,
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) throw new Error(`twilio: ${res.status} ${await res.text()}`);
  }
}

/** Logs the last digits only (development; refused in production by env.ts). */
export class LogTexter implements Texter {
  async send(to: string, body: string): Promise<void> {
    console.log(`[sms to …${to.slice(-4)}] ${body}`);
  }
}

/** Keeps every text, for tests. */
export class Recorder implements Texter {
  sent: { to: string; body: string }[] = [];
  async send(to: string, body: string): Promise<void> {
    this.sent.push({ to, body });
  }
  last(to: string): string | undefined {
    for (let i = this.sent.length - 1; i >= 0; i--) if (this.sent[i].to === to) return this.sent[i].body;
    return undefined;
  }
  codeFor(to: string): string | undefined {
    return this.last(to)?.match(/\b(\d{6})\b/)?.[1];
  }
}

/** E.164 for US numbers typed any way; "" when it isn't a phone number. */
export function e164(raw: string): string {
  const s = raw.trim();
  if (/^\+[1-9]\d{7,14}$/.test(s)) return s;
  const d = s.replace(/\D/g, "");
  if (d.length === 10) return "+1" + d;
  if (d.length === 11 && d.startsWith("1")) return "+" + d;
  return "";
}

/** Production without Twilio: refuses, so a code is never only logged. */
export class NoTexter implements Texter {
  async send(): Promise<void> {
    throw new Error("texting isn't set up: set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and TWILIO_FROM");
  }
}
