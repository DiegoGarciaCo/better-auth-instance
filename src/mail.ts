// Emailing sign-in codes (SMTP, e.g. Amazon SES's SMTP endpoint).
import nodemailer from "nodemailer";

export interface Mailer {
  /** fromName replaces the sender's display name (the address stays MAIL_FROM's). */
  send(to: string, subject: string, text: string, html: string, fromName?: string): Promise<void>;
}

export class SMTPMailer implements Mailer {
  private t: nodemailer.Transporter;
  constructor(host: string, port: number, user: string, pass: string, private from: string) {
    this.t = nodemailer.createTransport({
      host,
      port,
      secure: port === 465,
      auth: user ? { user, pass } : undefined,
    });
  }
  async send(to: string, subject: string, text: string, html: string, fromName?: string): Promise<void> {
    let from: string | { name: string; address: string } = this.from;
    if (fromName) {
      const address = this.from.match(/<([^>]+)>/)?.[1] ?? this.from;
      from = { name: fromName, address };
    }
    await this.t.sendMail({ from, to, subject, text, html });
  }
}

/** Development: logs where it would have sent (never the code). */
export class LogMailer implements Mailer {
  async send(to: string, subject: string): Promise<void> {
    console.log(`[email to ${to.replace(/^(.).*@/, "$1…@")}] ${subject}`);
  }
}

/** Production without SMTP: refuses, so no code silently goes nowhere. */
export class NoMailer implements Mailer {
  async send(): Promise<void> {
    throw new Error("email isn't set up (SMTP_HOST, MAIL_FROM)");
  }
}

/** Tests: keeps every email. */
export class MailRecorder implements Mailer {
  sent: { to: string; subject: string; text: string; html: string; fromName?: string }[] = [];
  async send(to: string, subject: string, text: string, html: string, fromName?: string): Promise<void> {
    this.sent.push({ to, subject, text, html, fromName });
  }
  codeFor(to: string): string | undefined {
    const m = [...this.sent].reverse().find((e) => e.to === to);
    return m?.text.match(/\b(\d{6})\b/)?.[1];
  }
  count(to: string): number {
    return this.sent.filter((e) => e.to === to).length;
  }
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/**
 * The sign-in code email, plain and simple. With a brand (an agent's business in Rehoboth) the
 * email is theirs: their name in the subject and sender, the app named only in small print.
 */
export function codeEmail(appName: string, code: string, brand = "") {
  const shown = brand || appName;
  const subject = `${code} is your ${shown} sign-in code`;
  const via = brand && brand !== appName ? `\n\nSent for ${brand} by ${appName}.` : "";
  const text = `${code} is your ${shown} sign-in code. It works for 10 minutes.\n\nIf you didn't ask for it, ignore this email: nobody can sign in without the code.${via}`;
  const html = `<!doctype html><html><body style="margin:0;background:#FBF7EF;font-family:-apple-system,Segoe UI,Inter,Arial,sans-serif;color:#23211F">
<div style="max-width:440px;margin:0 auto;padding:32px 24px">
<p style="font-size:15px;margin:0 0 16px">Your ${esc(shown)} sign-in code:</p>
<p style="font-size:34px;letter-spacing:6px;font-weight:700;color:#1F2F4A;margin:0 0 16px">${esc(code)}</p>
<p style="font-size:14px;margin:0 0 8px">It works for 10 minutes.</p>
<p style="font-size:13px;color:#6b6457;margin:0">If you didn't ask for it, ignore this email: nobody can sign in without the code.</p>${
    via ? `\n<p style="font-size:12px;color:#8a8273;margin:16px 0 0">Sent for ${esc(brand)} by ${esc(appName)}.</p>` : ""
  }
</div></body></html>`;
  return { subject, text, html, fromName: brand || undefined };
}
