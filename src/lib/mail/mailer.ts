import nodemailer from "nodemailer";
import { getEnv } from "@/lib/env";

export interface EmailPayload {
  to: string;
  subject: string;
  text: string;
  html: string;
}

export interface InviteEmailInput {
  to: string;
  name: string;
  inviteUrl: string;
  expiresAt: Date;
  userType?: "internal" | "external";
  invitedByName?: string;
}

export interface MagicLinkEmailInput {
  to: string;
  url: string;
  expiresInMinutes?: number;
}

export interface EmailOtpInput {
  to: string;
  otp: string;
  purpose?: "sign-in" | "email-verification" | "forget-password" | "change-email";
  expiresInMinutes?: number;
}

export interface PasswordResetEmailInput {
  to: string;
  url: string;
  name?: string;
  expiresInMinutes?: number;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sanitizeHeader(value: string): string {
  return value.replaceAll(/[\r\n]+/g, " ").trim();
}

function assertSafeHttpUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Email link URL must be a valid http:// or https:// URL.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Email link URL must use http:// or https://.");
  }
  return parsed.toString();
}

function formatExpiryId(date: Date): string {
  return `${new Intl.DateTimeFormat("id-ID", {
    dateStyle: "long",
    timeStyle: "short",
    timeZone: "Asia/Jakarta",
  }).format(date)} WIB`;
}

function renderLayout(params: {
  brandName: string;
  heading: string;
  bodyHtml: string;
  footerNote: string;
}): string {
  const safeBrand = escapeHtml(params.brandName);
  const safeHeading = escapeHtml(params.heading);
  const safeFooter = escapeHtml(params.footerNote);

  return [
    "<!DOCTYPE html>",
    '<html lang="id">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    `<title>${safeHeading}</title>`,
    "</head>",
    '<body style="margin:0;padding:0;background-color:#f4f5f4;color:#171a18;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;line-height:1.6;">',
    '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f4f5f4;padding:32px 16px;">',
    "<tr>",
    '<td align="center">',
    '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background-color:#ffffff;border:1px solid #e1e5e2;border-radius:10px;overflow:hidden;">',
    "<tr>",
    '<td style="padding:20px 28px;border-bottom:1px solid #eef1ee;">',
    `<span style="font-size:15px;font-weight:700;color:#0f5132;letter-spacing:-0.01em;">${safeBrand}</span>`,
    "</td>",
    "</tr>",
    "<tr>",
    '<td style="padding:28px;">',
    `<h1 style="margin:0 0 16px;font-size:20px;font-weight:700;line-height:1.3;color:#171a18;">${safeHeading}</h1>`,
    params.bodyHtml,
    "</td>",
    "</tr>",
    "<tr>",
    '<td style="padding:18px 28px;background-color:#f9faf9;border-top:1px solid #eef1ee;font-size:12px;color:#5a635d;">',
    `<p style="margin:0;">${safeFooter}</p>`,
    "</td>",
    "</tr>",
    "</table>",
    "</td>",
    "</tr>",
    "</table>",
    "</body>",
    "</html>",
  ].join("");
}

function renderActionButton(label: string, safeUrl: string): string {
  const escapedUrl = escapeHtml(safeUrl);
  const escapedLabel = escapeHtml(label);
  return [
    '<p style="margin:24px 0;">',
    `<a href="${escapedUrl}" style="display:inline-block;padding:12px 22px;background-color:#0f5132;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;border-radius:6px;">${escapedLabel}</a>`,
    "</p>",
    '<p style="margin:12px 0 0;font-size:12px;color:#5a635d;">Jika tombol tidak berfungsi, salin tautan berikut ke peramban Anda:</p>',
    `<p style="margin:6px 0 0;font-size:12px;word-break:break-all;color:#0f5132;">${escapedUrl}</p>`,
  ].join("");
}

export async function sendTransactionalEmail(input: EmailPayload): Promise<void> {
  const env = getEnv();
  const to = sanitizeHeader(input.to);
  const from = sanitizeHeader(env.MAIL_FROM);
  const subject = sanitizeHeader(input.subject);

  if (!to) {
    throw new Error("Recipient email address is required.");
  }

  if (env.MAIL_TRANSPORT === "resend") {
    if (!env.RESEND_API_KEY) {
      throw new Error("RESEND_API_KEY is required when MAIL_TRANSPORT=resend.");
    }

    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [to],
        subject,
        text: input.text,
        html: input.html,
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (!response.ok) {
      throw new Error(`Resend email delivery failed (HTTP ${response.status}).`);
    }
    return;
  }

  if (!env.SMTP_HOST) {
    throw new Error("SMTP_HOST is required when MAIL_TRANSPORT=smtp.");
  }

  const transporter = nodemailer.createTransport({
    host: env.SMTP_HOST,
    port: env.SMTP_PORT,
    secure: env.SMTP_SECURE,
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
    ...(env.SMTP_USER || env.SMTP_PASS
      ? {
          auth: {
            user: env.SMTP_USER ?? "",
            pass: env.SMTP_PASS ?? "",
          },
        }
      : {}),
  });

  await transporter.sendMail({
    from,
    to,
    subject,
    text: input.text,
    html: input.html,
  });
}

export async function sendInviteEmail(input: InviteEmailInput): Promise<void> {
  const env = getEnv();
  const brandName = env.SSO_BRAND_NAME;
  const safeUrl = assertSafeHttpUrl(input.inviteUrl);
  const expiryText = formatExpiryId(input.expiresAt);
  const accountLabel =
    input.userType === "external" ? "akun tamu / klien" : "akun internal";
  const inviterLineText = input.invitedByName
    ? `${input.invitedByName} mengundang Anda untuk mengaktifkan ${accountLabel} di ${brandName}.`
    : `Anda diundang untuk mengaktifkan ${accountLabel} di ${brandName}.`;
  const inviterLineHtml = input.invitedByName
    ? `${escapeHtml(input.invitedByName)} mengundang Anda untuk mengaktifkan ${escapeHtml(accountLabel)} di ${escapeHtml(brandName)}.`
    : `Anda diundang untuk mengaktifkan ${escapeHtml(accountLabel)} di ${escapeHtml(brandName)}.`;

  const subject = `Undangan aktivasi akun ${brandName}`;
  const text = [
    `Halo ${input.name},`,
    "",
    inviterLineText,
    "Buka tautan berikut untuk melengkapi nama dan membuat kata sandi baru (minimal 12 karakter):",
    safeUrl,
    "",
    `Tautan ini hanya dapat digunakan satu kali dan berlaku hingga ${expiryText}.`,
    "Jika Anda tidak merasa menantikan undangan ini, abaikan email ini.",
  ].join("\n");

  const html = renderLayout({
    brandName,
    heading: `Aktivasi akun ${brandName}`,
    bodyHtml: [
      `<p style="margin:0 0 12px;font-size:14px;">Halo ${escapeHtml(input.name)},</p>`,
      `<p style="margin:0 0 12px;font-size:14px;">${inviterLineHtml}</p>`,
      '<p style="margin:0 0 12px;font-size:14px;">Klik tombol di bawah untuk melengkapi profil dan membuat kata sandi baru (minimal 12 karakter).</p>',
      renderActionButton("Aktifkan Akun", safeUrl),
      `<p style="margin:20px 0 0;font-size:13px;color:#3d4540;">Tautan ini hanya berlaku satu kali hingga <strong>${escapeHtml(expiryText)}</strong>.</p>`,
    ].join(""),
    footerNote:
      "Jika Anda tidak merasa menantikan undangan ini, silakan abaikan email ini. Jangan bagikan tautan aktivasi kepada siapa pun.",
  });

  await sendTransactionalEmail({ to: input.to, subject, text, html });
}

export async function sendMagicLinkEmail(
  input: MagicLinkEmailInput,
): Promise<void> {
  const env = getEnv();
  const brandName = env.SSO_BRAND_NAME;
  const safeUrl = assertSafeHttpUrl(input.url);
  const expiresMinutes = input.expiresInMinutes ?? 10;

  const subject = `Tautan masuk ${brandName}`;
  const text = [
    `Halo,`,
    "",
    `Gunakan tautan berikut untuk masuk ke akun ${brandName} Anda:`,
    safeUrl,
    "",
    `Tautan ini hanya berlaku satu kali selama ${expiresMinutes} menit.`,
    "Jika Anda tidak meminta tautan ini, abaikan email ini.",
  ].join("\n");

  const html = renderLayout({
    brandName,
    heading: "Tautan masuk akun",
    bodyHtml: [
      '<p style="margin:0 0 12px;font-size:14px;">Halo,</p>',
      `<p style="margin:0 0 12px;font-size:14px;">Gunakan tombol di bawah untuk masuk ke <strong>${escapeHtml(brandName)}</strong> tanpa mengetik kata sandi.</p>`,
      renderActionButton("Masuk Sekarang", safeUrl),
      `<p style="margin:20px 0 0;font-size:13px;color:#3d4540;">Tautan ini hanya dapat digunakan satu kali dan kedaluwarsa dalam <strong>${expiresMinutes} menit</strong>.</p>`,
    ].join(""),
    footerNote:
      "Jika Anda tidak meminta tautan masuk ini, abaikan email ini. Jangan bagikan tautan ini kepada orang lain.",
  });

  await sendTransactionalEmail({ to: input.to, subject, text, html });
}

const OTP_PURPOSE_COPY: Record<
  NonNullable<EmailOtpInput["purpose"]>,
  { subjectPrefix: string; heading: string; description: string }
> = {
  "sign-in": {
    subjectPrefix: "Kode verifikasi masuk",
    heading: "Kode masuk satu kali",
    description: "Masukkan kode berikut untuk melanjutkan proses masuk ke akun Anda:",
  },
  "email-verification": {
    subjectPrefix: "Kode verifikasi email",
    heading: "Verifikasi alamat email",
    description: "Masukkan kode berikut untuk memverifikasi alamat email Anda:",
  },
  "forget-password": {
    subjectPrefix: "Kode reset kata sandi",
    heading: "Verifikasi reset kata sandi",
    description: "Masukkan kode berikut untuk mengatur ulang kata sandi akun Anda:",
  },
  "change-email": {
    subjectPrefix: "Kode konfirmasi perubahan email",
    heading: "Konfirmasi perubahan email",
    description: "Masukkan kode berikut untuk mengonfirmasi perubahan alamat email Anda:",
  },
};

export async function sendEmailOtpEmail(input: EmailOtpInput): Promise<void> {
  const env = getEnv();
  const brandName = env.SSO_BRAND_NAME;
  const expiresMinutes = input.expiresInMinutes ?? 10;
  const copy = OTP_PURPOSE_COPY[input.purpose ?? "sign-in"];
  const safeOtp = escapeHtml(input.otp.trim());

  const subject = `${copy.subjectPrefix} ${brandName}`;
  const text = [
    "Halo,",
    "",
    copy.description,
    input.otp.trim(),
    "",
    `Kode ini berlaku selama ${expiresMinutes} menit. Jangan bagikan kode ini kepada siapa pun.`,
    "Jika Anda tidak meminta kode ini, abaikan email ini.",
  ].join("\n");

  const html = renderLayout({
    brandName,
    heading: copy.heading,
    bodyHtml: [
      '<p style="margin:0 0 12px;font-size:14px;">Halo,</p>',
      `<p style="margin:0 0 16px;font-size:14px;">${escapeHtml(copy.description)}</p>`,
      `<div style="margin:18px 0;padding:16px 20px;background-color:#f4f7f5;border:1px solid #d5e0d9;border-radius:8px;text-align:center;">`,
      `<span style="font-size:28px;font-weight:700;letter-spacing:0.24em;color:#0f5132;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;">${safeOtp}</span>`,
      "</div>",
      `<p style="margin:16px 0 0;font-size:13px;color:#3d4540;">Kode ini berlaku selama <strong>${expiresMinutes} menit</strong> dan hanya dapat digunakan satu kali.</p>`,
    ].join(""),
    footerNote:
      "Tim kami tidak pernah meminta kode verifikasi Anda. Jika Anda tidak melakukan permintaan ini, abaikan email ini.",
  });

  await sendTransactionalEmail({ to: input.to, subject, text, html });
}

export async function sendPasswordResetEmail(
  input: PasswordResetEmailInput,
): Promise<void> {
  const env = getEnv();
  const brandName = env.SSO_BRAND_NAME;
  const safeUrl = assertSafeHttpUrl(input.url);
  const expiresMinutes = input.expiresInMinutes ?? 30;
  const greetingText = input.name ? `Halo ${input.name},` : "Halo,";
  const greetingHtml = input.name
    ? `Halo ${escapeHtml(input.name)},`
    : "Halo,";

  const subject = `Atur ulang kata sandi ${brandName}`;
  const text = [
    greetingText,
    "",
    `Kami menerima permintaan untuk mengatur ulang kata sandi akun ${brandName} Anda.`,
    "Buka tautan berikut untuk membuat kata sandi baru (minimal 12 karakter):",
    safeUrl,
    "",
    `Tautan ini berlaku selama ${expiresMinutes} menit.`,
    "Jika Anda tidak mengajukan permintaan ini, abaikan email ini. Kata sandi Anda tetap aman.",
  ].join("\n");

  const html = renderLayout({
    brandName,
    heading: "Atur ulang kata sandi",
    bodyHtml: [
      `<p style="margin:0 0 12px;font-size:14px;">${greetingHtml}</p>`,
      `<p style="margin:0 0 12px;font-size:14px;">Kami menerima permintaan untuk mengatur ulang kata sandi akun <strong>${escapeHtml(brandName)}</strong> Anda.</p>`,
      '<p style="margin:0 0 12px;font-size:14px;">Klik tombol di bawah untuk membuat kata sandi baru (minimal 12 karakter).</p>',
      renderActionButton("Atur Ulang Kata Sandi", safeUrl),
      `<p style="margin:20px 0 0;font-size:13px;color:#3d4540;">Tautan ini berlaku selama <strong>${expiresMinutes} menit</strong>.</p>`,
    ].join(""),
    footerNote:
      "Jika Anda tidak merasa meminta perubahan kata sandi, silakan abaikan email ini. Kata sandi lama Anda tidak akan berubah.",
  });

  await sendTransactionalEmail({ to: input.to, subject, text, html });
}
