/**
 * MY KOST — Netlify Cloud Function (Zero-Dependency SMTP Gmail + Stateless OTP)
 * -----------------------------------------------------------------------------
 * Simpan file ini di: netlify/functions/otp.js
 * Lalu atur Environment Variables di Netlify Dashboard > Site configuration > Environment variables:
 *   - GMAIL_USER         = kostwidodo@gmail.com
 *   - GMAIL_APP_PASSWORD = (16 karakter App Password Gmail Anda)
 *   - OTP_SECRET         = (opsional, teks acak rahasia untuk tanda tangan OTP)
 */

const tls = require('tls');
const crypto = require('crypto');

const ALLOWED_EMAIL = (process.env.ALLOWED_EMAIL || process.env.GMAIL_USER || 'kostwidodo@gmail.com').trim().toLowerCase();
const GMAIL_USER = (process.env.GMAIL_USER || ALLOWED_EMAIL).trim();
const GMAIL_APP_PASSWORD = (process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
const FROM_NAME = (process.env.SMTP_FROM_NAME || 'MY KOST Security').trim();
const OTP_SECRET = process.env.OTP_SECRET || (GMAIL_APP_PASSWORD ? `mk_${GMAIL_APP_PASSWORD}` : 'mykost_default_secret');
const OTP_EXPIRY_MS = 10 * 60 * 1000; // 10 menit

function jsonResponse(statusCode, payload) {
    return {
        statusCode,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
        },
        body: JSON.stringify(payload)
    };
}

function signOtpChallenge(email, otp, exp) {
    return crypto
        .createHmac('sha256', OTP_SECRET)
        .update(`${email}:${otp}:${exp}`)
        .digest('hex');
}

function timingSafeHexEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

/**
 * Pengirim email HTML langsung ke SMTP Gmail SSL (port 465)
 * Menggunakan modul native Node.js (tls) — tidak membutuhkan package.json / npm install
 */
function sendGmailSmtp({ to, subject, htmlBody }) {
    return new Promise((resolve, reject) => {
        if (!GMAIL_USER || !GMAIL_APP_PASSWORD) {
            return reject(new Error('Environment Variable GMAIL_APP_PASSWORD belum diatur di Netlify Dashboard.'));
        }

        const socket = tls.connect({
            host: 'smtp.gmail.com',
            port: 465,
            servername: 'smtp.gmail.com',
            rejectUnauthorized: true
        });

        let buffer = '';
        let pendingResolve = null;
        let pendingReject = null;
        let settled = false;

        const finishErr = (err) => {
            if (settled) return;
            settled = true;
            try { socket.destroy(); } catch (e) {}
            if (pendingReject) {
                const r = pendingReject;
                pendingResolve = null;
                pendingReject = null;
                r(err);
            }
            reject(err);
        };

        socket.setTimeout(15000);
        socket.on('timeout', () => finishErr(new Error('Koneksi ke SMTP Gmail timeout.')));
        socket.on('error', (err) => finishErr(new Error(`SMTP Error: ${err.message}`)));

        socket.on('data', (chunk) => {
            buffer += chunk.toString('utf8');
            const lines = buffer.split('\r\n');
            buffer = lines.pop() || '';

            for (const line of lines) {
                if (!line) continue;
                // Baris akhir respons multiline SMTP memiliki spasi pada karakter ke-4
                if (line.length >= 4 && line[3] === ' ') {
                    const code = parseInt(line.slice(0, 3), 10);
                    if (pendingResolve) {
                        const resFn = pendingResolve;
                        pendingResolve = null;
                        pendingReject = null;
                        resFn({ code, line });
                    }
                }
            }
        });

        const readResp = () => new Promise((res, rej) => {
            pendingResolve = res;
            pendingReject = rej;
        });

        const sendCmd = async (cmd, expectedCodes) => {
            const p = readResp();
            socket.write(`${cmd}\r\n`);
            const resp = await p;
            if (!expectedCodes.includes(resp.code)) {
                throw new Error(`SMTP menolak perintah (${resp.code}): ${resp.line}`);
            }
            return resp;
        };

        (async () => {
            try {
                const greet = await readResp();
                if (greet.code !== 220) throw new Error(`SMTP greeting gagal (${greet.code})`);

                await sendCmd('EHLO netlify.app', [250]);
                await sendCmd('AUTH LOGIN', [334]);
                await sendCmd(Buffer.from(GMAIL_USER).toString('base64'), [334]);
                await sendCmd(Buffer.from(GMAIL_APP_PASSWORD).toString('base64'), [235]);
                await sendCmd(`MAIL FROM:<${GMAIL_USER}>`, [250]);
                await sendCmd(`RCPT TO:<${to}>`, [250, 251]);
                await sendCmd('DATA', [354]);

                const encodedSubj = `=?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=`;
                const headers = [
                    `Date: ${new Date().toUTCString()}`,
                    `From: ${FROM_NAME} <${GMAIL_USER}>`,
                    `To: <${to}>`,
                    `Subject: ${encodedSubj}`,
                    'MIME-Version: 1.0',
                    'Content-Type: text/html; charset=UTF-8',
                    'Content-Transfer-Encoding: base64'
                ].join('\r\n');

                const bodyB64 = Buffer.from(htmlBody, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n');
                const dataPromise = readResp();
                socket.write(`${headers}\r\n\r\n${bodyB64}\r\n.\r\n`);
                const dataResp = await dataPromise;
                if (dataResp.code !== 250) {
                    throw new Error(`Pengiriman email ditolak (${dataResp.code}): ${dataResp.line}`);
                }

                try { await sendCmd('QUIT', [221, 250]); } catch (e) {}
                if (!settled) {
                    settled = true;
                    socket.end();
                    resolve();
                }
            } catch (err) {
                finishErr(err);
            }
        })();
    });
}

exports.handler = async (event) => {
    const qs = event.queryStringParameters || {};

    // 1. Cek status otomatis (dipanggil index.html saat halaman dibuka)
    if (event.httpMethod === 'GET' && qs.action === 'ping') {
        return jsonResponse(200, {
            ok: true,
            provider: 'netlify-smtp',
            configured: Boolean(GMAIL_USER && GMAIL_APP_PASSWORD),
            allowedEmail: ALLOWED_EMAIL
        });
    }

    if (event.httpMethod !== 'POST') {
        return jsonResponse(405, { ok: false, error: 'Method tidak diizinkan.' });
    }

    let payload = {};
    try {
        payload = JSON.parse(event.body || '{}');
    } catch (e) {
        return jsonResponse(400, { ok: false, error: 'Format JSON tidak valid.' });
    }

    const action = payload.action || '';

    // 2. Kirim Kode OTP 6 Digit langsung ke kostwidodo@gmail.com
    if (action === 'request_otp') {
        const email = String(payload.email || '').trim().toLowerCase();
        if (!email || !email.includes('@')) {
            return jsonResponse(400, { ok: false, error: 'Masukkan alamat email yang valid.' });
        }
        if (email !== ALLOWED_EMAIL) {
            return jsonResponse(403, { ok: false, error: `Email tidak terdaftar. Gunakan ${ALLOWED_EMAIL}.` });
        }

        const otp = String(crypto.randomInt(100000, 1000000));
        const exp = Date.now() + OTP_EXPIRY_MS;
        const sig = signOtpChallenge(email, otp, exp);

        const htmlBody = `
            <div style="font-family:Arial,Helvetica,sans-serif;max-width:480px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:16px;background:#ffffff;">
                <h2 style="margin:0 0 8px;color:#312e81;">MY KOST — Verifikasi Login</h2>
                <p style="margin:0 0 16px;color:#475569;font-size:14px;line-height:1.6;">
                    Gunakan kode OTP 6 digit berikut untuk masuk ke panel pengelola MY KOST:
                </p>
                <div style="text-align:center;padding:18px;background:#eef2ff;border:1px dashed #6366f1;border-radius:12px;margin:16px 0;">
                    <span style="font-size:32px;font-weight:800;letter-spacing:8px;color:#3730a3;">${otp}</span>
                </div>
                <p style="margin:0;color:#64748b;font-size:12px;">
                    Kode berlaku selama <b>10 menit</b>. Jangan bagikan kode ini kepada siapa pun.
                </p>
            </div>
        `;

        try {
            await sendGmailSmtp({
                to: email,
                subject: `Kode Login MY KOST: ${otp}`,
                htmlBody
            });
            return jsonResponse(200, {
                ok: true,
                message: `Kode OTP 6 digit telah dikirim ke ${email}. Silakan cek Inbox/Spam Gmail Anda.`,
                cooldown: 60,
                challenge: { exp, sig }
            });
        } catch (err) {
            return jsonResponse(500, { ok: false, error: err.message });
        }
    }

    // 3. Verifikasi Kode OTP 6 Digit
    if (action === 'verify_otp') {
        const email = String(payload.email || '').trim().toLowerCase();
        const otp = String(payload.otp || '').replace(/\D+/g, '');
        const challenge = payload.challenge || {};

        if (!email || otp.length !== 6 || !challenge.exp || !challenge.sig) {
            return jsonResponse(400, { ok: false, error: 'Data verifikasi OTP tidak lengkap.' });
        }
        if (Date.now() > Number(challenge.exp)) {
            return jsonResponse(401, { ok: false, error: 'Kode OTP sudah kedaluwarsa. Silakan minta kode baru.' });
        }

        const expectedSig = signOtpChallenge(email, otp, Number(challenge.exp));
        if (!timingSafeHexEqual(expectedSig, String(challenge.sig))) {
            return jsonResponse(401, { ok: false, error: 'Kode OTP salah. Silakan periksa kembali inbox Gmail Anda.' });
        }

        return jsonResponse(200, {
            ok: true,
            user: { email, name: 'Owner MY KOST', role: 'owner' }
        });
    }

    // 4. Kirim Email Invoice / Email Tes langsung via SMTP Gmail
    if (action === 'send_email') {
        const to = String(payload.to || '').trim();
        const subject = String(payload.subject || 'Informasi dari MY KOST').trim();
        const bodyText = String(payload.body || '').trim();

        if (!to || !to.includes('@') || !bodyText) {
            return jsonResponse(400, { ok: false, error: 'Alamat email tujuan dan isi pesan wajib diisi.' });
        }

        const safeBody = bodyText
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/\n/g, '<br>');

        const htmlBody = `
            <div style="font-family:Arial,Helvetica,sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:16px;background:#ffffff;">
                <div style="padding-bottom:12px;margin-bottom:14px;border-bottom:2px solid #4f46e5;">
                    <h2 style="margin:0;color:#312e81;font-size:18px;">${subject.replace(/</g, '&lt;')}</h2>
                </div>
                <div style="color:#334155;font-size:14px;line-height:1.7;">${safeBody}</div>
                <p style="margin:18px 0 0;padding-top:10px;border-top:1px solid #f1f5f9;color:#94a3b8;font-size:11px;">
                    Dikirim otomatis melalui sistem manajemen MY KOST (Netlify Cloud).
                </p>
            </div>
        `;

        try {
            await sendGmailSmtp({ to, subject, htmlBody });
            return jsonResponse(200, { ok: true, message: `Email berhasil dikirim langsung ke ${to}!` });
        } catch (err) {
            return jsonResponse(500, { ok: false, error: err.message });
        }
    }

    return jsonResponse(400, { ok: false, error: 'Action tidak dikenali.' });
};
