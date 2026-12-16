'use strict';

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function sendFixNotification({
  to,
  orderName,
  fixUrl,
  reason,
  resendApiKey = process.env.RESEND_API_KEY || '',
  fromEmail = process.env.EMAIL_FROM || 'orders@example.com',
  fetchImpl = fetch
}) {
  const cleanTo = String(to || '').trim();
  if (!cleanTo || !fixUrl) {
    return { sent: false, reason: 'Missing recipient email or fixUrl.' };
  }
  if (!resendApiKey) {
    return { sent: false, reason: 'RESEND_API_KEY not configured (notification skipped).' };
  }

  const subject = `Action needed: Confirm shipping address for order ${orderName || ''}`.trim();
  const html = `
    <div style="font-family:system-ui,sans-serif;max-width:520px;margin:0 auto;color:#0f172a;">
      <h2>Confirm your shipping address (${escapeHtml(orderName)})</h2>
      <p>${escapeHtml(reason || 'We noticed a potential issue with your shipping address (such as a missing apartment/unit number).')}</p>
      <p>Please confirm or update your address below so your order ships without carrier delays:</p>
      <p style="margin:20px 0;">
        <a href="${escapeHtml(fixUrl)}" style="background:#1d4ed8;color:#fff;padding:12px 18px;border-radius:8px;text-decoration:none;font-weight:600;">Confirm Shipping Address</a>
      </p>
      <p style="font-size:12px;color:#64748b;">Or copy this link: ${escapeHtml(fixUrl)}</p>
    </div>
  `;

  const res = await fetchImpl('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${resendApiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: fromEmail,
      to: [cleanTo],
      subject,
      html
    })
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Resend HTTP ${res.status}: ${errText.slice(0, 180)}`);
  }

  const data = await res.json();
  return { sent: true, id: data.id || '' };
}

module.exports = { sendFixNotification };
