'use strict';

require('dotenv').config();
const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { createDb, DEFAULT_RULES, PLAN_LIMITS } = require('./db');
const { validateAddress, decideAction } = require('./validator');
const {
  verifyShopifyWebhookHmac,
  verifyShopifyOAuthHmac,
  verifyShopifyAppProxyHmac,
  createShopifyClient
} = require('./shopify');
const { processOrderWebhook, scanHistoricalOrders } = require('./scanner');

function isValidShopDomain(shop) {
  return /^[a-zA-Z0-9][a-zA-Z0-9-]*\.myshopify\.com$/.test(String(shop || ''));
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function createApp({ db = createDb(), shopifyClient = createShopifyClient() } = {}) {
  const app = express();
  const apiKey = process.env.SHOPIFY_API_KEY || '';
  const apiSecret = process.env.SHOPIFY_API_SECRET || '';
  const appUrl = (process.env.APP_URL || 'http://localhost:3080').replace(/\/+$/, '');
  const scopes = process.env.SHOPIFY_SCOPES || 'read_orders,write_orders,read_fulfillments,write_fulfillments,read_assigned_fulfillment_orders,write_assigned_fulfillment_orders,read_merchant_managed_fulfillment_orders,write_merchant_managed_fulfillment_orders,write_app_proxy';

  // Raw body capture for Shopify Webhook HMAC verification
  app.use('/webhooks', express.raw({ type: 'application/json' }));
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false }));

  // CORS for Checkout UI Extension (runs on *.shopify.com / *.myshopify.com / shopifycdn)
  app.use('/api/extension', (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });

  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.get('/health', (_req, res) => {
    res.json({ ok: true, service: 'shopify-address-shield', version: '1.0.0' });
  });

  app.get('/privacy', (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Privacy Policy — Address Shield</title></head><body style="font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.6;color:#0f172a;"><h1>Privacy Policy — Address Shield &amp; Risk Guard</h1><p>Address Shield processes order shipping addresses solely to validate deliverability, prevent carrier address correction fees, apply requested fulfillment holds, and let customers confirm corrected shipping details.</p><h2>Data Retention &amp; GDPR</h2><p>Customer addresses and order references are stored only for active stores and are automatically deleted or redacted upon Shopify <code>app/uninstalled</code>, <code>customers/redact</code>, and <code>shop/redact</code> webhooks.</p></body></html>`);
  });

  app.get('/terms', (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Terms of Service — Address Shield</title></head><body style="font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.6;color:#0f172a;"><h1>Terms of Service — Address Shield &amp; Risk Guard</h1><p>Address Shield provides automated address validation, residential/commercial indicator tagging, and fulfillment hold automation on a best-effort basis using merchant-configured rules and third-party postal/carrier validation APIs.</p></body></html>`);
  });

  // --- OAuth Flow ---
  app.get('/auth', (req, res) => {
    const shop = String(req.query.shop || '').trim();
    if (!isValidShopDomain(shop)) {
      return res.status(400).send('Invalid shop domain (expected *.myshopify.com).');
    }
    if (!apiKey) {
      return res.status(500).send('SHOPIFY_API_KEY is not configured.');
    }
    const state = crypto.randomBytes(16).toString('hex');
    const redirectUri = `${appUrl}/auth/callback`;
    const installUrl = `https://${shop}/admin/oauth/authorize?client_id=${encodeURIComponent(apiKey)}&scope=${encodeURIComponent(scopes)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=${state}`;
    res.redirect(installUrl);
  });

  app.get('/auth/callback', async (req, res) => {
    const { shop, code } = req.query;
    if (!isValidShopDomain(shop) || !code) {
      return res.status(400).send('Missing shop or OAuth code.');
    }
    if (apiSecret && !verifyShopifyOAuthHmac(req.query, apiSecret)) {
      return res.status(401).send('Invalid OAuth HMAC.');
    }
    try {
      const tokenRes = await fetch(`https://${shop}/admin/oauth/access_token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_id: apiKey, client_secret: apiSecret, code })
      });
      if (!tokenRes.ok) {
        return res.status(502).send(`Token exchange failed (${tokenRes.status}).`);
      }
      const tokenData = await tokenRes.json();
      db.upsertShop({
        shop,
        accessToken: tokenData.access_token,
        scope: tokenData.scope || scopes
      });
      res.redirect(`/?shop=${encodeURIComponent(shop)}`);
    } catch (err) {
      res.status(500).send(`OAuth error: ${err.message}`);
    }
  });

  // --- Shopify Webhooks ---
  function requireWebhookHmac(req, res) {
    if (!apiSecret) return true; // Local dev without secret configured
    const hmac = req.get('X-Shopify-Hmac-Sha256');
    if (!verifyShopifyWebhookHmac(req.body, hmac, apiSecret)) {
      res.status(401).send('Invalid webhook HMAC.');
      return false;
    }
    return true;
  }

  app.post('/webhooks/orders-create', async (req, res) => {
    if (!requireWebhookHmac(req, res)) return;
    const shop = req.get('X-Shopify-Shop-Domain');
    if (!shop) return res.status(400).send('Missing X-Shopify-Shop-Domain.');

    let payload;
    try {
      payload = JSON.parse(req.body.toString('utf8'));
    } catch {
      return res.status(400).send('Invalid JSON payload.');
    }

    try {
      const result = await processOrderWebhook({ shop, orderPayload: payload, db, shopifyClient });
      res.status(200).json({ ok: true, ...result });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/webhooks/app-uninstalled', (req, res) => {
    if (!requireWebhookHmac(req, res)) return;
    const shop = req.get('X-Shopify-Shop-Domain');
    if (shop) db.deleteShopData(shop);
    res.status(200).json({ ok: true });
  });

  app.post('/webhooks/compliance', (req, res) => {
    if (!requireWebhookHmac(req, res)) return;
    const topic = req.get('X-Shopify-Topic');
    const shop = req.get('X-Shopify-Shop-Domain');
    let payload = {};
    try {
      payload = JSON.parse(req.body.toString('utf8'));
    } catch {
      payload = {};
    }

    if (topic === 'shop/redact' && shop) {
      db.deleteShopData(shop);
    } else if (topic === 'customers/redact' && shop && payload.customer?.email) {
      db.redactCustomer(shop, payload.customer.email);
    }
    res.status(200).json({ ok: true });
  });

  // --- App Proxy Verification ---
  app.get('/proxy/status', (req, res) => {
    if (apiSecret && !verifyShopifyAppProxyHmac(req.query, apiSecret)) {
      return res.status(401).json({ error: 'Invalid App Proxy signature.' });
    }
    const orderId = String(req.query.order_id || '');
    const shop = String(req.query.shop || '');
    const val = shop && orderId ? db.getValidationByOrder(shop, orderId) : null;
    res.json({ ok: true, validation: val });
  });

  // --- Admin Dashboard API ---
  function ensureDemoOrShop(shop) {
    const cleanShop = String(shop || 'demo-store.myshopify.com').trim();
    let row = db.getShop(cleanShop);
    if (!row && cleanShop === 'demo-store.myshopify.com') {
      row = db.upsertShop({ shop: cleanShop, accessToken: 'demo-token', scope: scopes });
    }
    return row;
  }

  app.get('/api/dashboard', (req, res) => {
    const cleanShop = String(req.query.shop || 'demo-store.myshopify.com').trim();
    const shopRow = ensureDemoOrShop(cleanShop);
    if (!shopRow) {
      return res.json({
        needsAuth: true,
        shop: cleanShop,
        authUrl: `/auth?shop=${encodeURIComponent(cleanShop)}`,
        planTier: 'free',
        plan: PLAN_LIMITS.free,
        plans: PLAN_LIMITS,
        validationsUsed: 0,
        rules: DEFAULT_RULES,
        latestScan: null,
        validations: []
      });
    }
    const validations = db.listValidations(shopRow.shop, 30);
    const latestScan = db.getLatestScanReport(shopRow.shop);
    res.json({
      shop: shopRow.shop,
      planTier: shopRow.plan_tier,
      plan: shopRow.plan,
      plans: PLAN_LIMITS,
      validationsUsed: shopRow.validations_used,
      provider: shopRow.provider,
      rules: shopRow.rules,
      latestScan,
      validations
    });
  });

  app.post('/api/rules', (req, res) => {
    const shopRow = ensureDemoOrShop(req.body.shop);
    if (!shopRow) return res.status(404).json({ error: 'Shop not found.' });
    const updated = db.updateShopRules(shopRow.shop, req.body.rules || {});
    res.json({ ok: true, rules: updated.rules });
  });

  app.post('/api/validate-test', async (req, res) => {
    const shopRow = ensureDemoOrShop(req.body.shop);
    const address = req.body.address || {};
    const validation = await validateAddress(address, { provider: shopRow ? shopRow.provider : 'auto' });
    const action = decideAction(validation, shopRow ? shopRow.rules : undefined);
    res.json({ ok: true, validation, action });
  });

  app.post('/api/scan-history', async (req, res) => {
    const shopRow = ensureDemoOrShop(req.body.shop);
    if (!shopRow) return res.status(404).json({ error: 'Shop not found.' });

    let orders = [];
    if (shopRow.access_token && shopRow.access_token !== 'demo-token') {
      try {
        orders = await shopifyClient.fetchRecentOrders(shopRow.shop, shopRow.access_token, 30, 50);
      } catch (err) {
        return res.status(502).json({ error: `Shopify order fetch failed: ${err.message}` });
      }
    } else {
      // Sample historical batch for local sandbox verification
      orders = req.body.sampleOrders || [
        { id: '1001', name: '#1001', shippingAddress: { address1: '350 Fifth Ave Apt', city: 'New York', provinceCode: 'NY', zip: '10118', countryCode: 'US' } },
        { id: '1002', name: '#1002', shippingAddress: { address1: 'PO Box 412', city: 'Austin', provinceCode: 'TX', zip: '78767', countryCode: 'US' } },
        { id: '1003', name: '#1003', shippingAddress: { address1: 'Main Street', city: 'Chicago', provinceCode: 'IL', zip: '6060', countryCode: 'US' } },
        { id: '1004', name: '#1004', shippingAddress: { address1: '1600 Amphitheatre Pkwy', city: 'Mountain View', provinceCode: 'CA', zip: '94043', countryCode: 'US' } }
      ];
    }

    const report = await scanHistoricalOrders({
      shop: shopRow.shop,
      orders,
      db,
      rules: shopRow.rules
    });
    res.json({ ok: true, report });
  });

  app.post('/api/billing/subscribe', async (req, res) => {
    const shopRow = ensureDemoOrShop(req.body.shop);
    const tier = String(req.body.planTier || 'starter');
    const plan = PLAN_LIMITS[tier];
    if (!shopRow || !plan) return res.status(400).json({ error: 'Invalid shop or planTier.' });

    if (tier === 'free') {
      db.updateShopPlan(shopRow.shop, 'free', '');
      return res.json({ ok: true, planTier: 'free', confirmationUrl: null });
    }
    if (shopRow.access_token === 'demo-token') {
      db.updateShopPlan(shopRow.shop, tier, 'demo-sub');
      return res.json({ ok: true, planTier: tier, confirmationUrl: null, demo: true });
    }

    try {
      const sub = await shopifyClient.createAppSubscription(shopRow.shop, shopRow.access_token, {
        name: `Address Shield - ${plan.name}`,
        priceUsd: plan.priceUsd,
        returnUrl: `${appUrl}/?shop=${encodeURIComponent(shopRow.shop)}&plan=${tier}`,
        test: process.env.NODE_ENV !== 'production'
      });
      res.json({ ok: true, confirmationUrl: sub.confirmationUrl, subscription: sub.appSubscription });
    } catch (err) {
      res.status(502).json({ error: err.message });
    }
  });

  // --- Checkout UI Extension & Customer Self-Fix Endpoints ---
  app.get('/api/extension/order-status', (req, res) => {
    const shop = String(req.query.shop || '').trim();
    const orderId = String(req.query.orderId || '').replace('gid://shopify/Order/', '').trim();
    if (!shop || !orderId) {
      return res.status(400).json({ error: 'Missing shop or orderId.' });
    }
    const val = db.getValidationByOrder(shop, orderId);
    if (!val) {
      return res.json({ found: false, needsFix: false });
    }
    const needsFix = val.status === 'INVALID' || val.status === 'WARNING';
    res.json({
      found: true,
      needsFix,
      status: val.status,
      issueCodes: val.issueCodes,
      holdApplied: val.holdApplied,
      originalAddress: val.originalAddress,
      normalizedAddress: val.normalizedAddress,
      fixToken: val.fix_token
    });
  });

  async function applyCustomerFix(val, newAddress) {
    const shopRow = db.getShop(val.shop);
    const validation = await validateAddress(newAddress, {
      provider: shopRow ? shopRow.provider : 'auto'
    });
    if (validation.status === 'INVALID') {
      return { ok: false, statusCode: 422, error: validation.messages.join(' ') || 'Address is still invalid.', validation };
    }

    const finalAddress = validation.normalizedAddress || validation.originalAddress;
    if (shopRow && shopRow.access_token && shopRow.access_token !== 'demo-token') {
      await shopifyClient.updateOrderShippingAddress(val.shop, shopRow.access_token, val.order_id, finalAddress);
      if (val.hold_applied) {
        const fOrders = await shopifyClient.getOrderFulfillmentOrders(val.shop, shopRow.access_token, val.order_id);
        for (const fo of fOrders) {
          const matchingHold = (fo.fulfillmentHolds || []).find((h) => h.handle === val.hold_handle || h.id === val.hold_id);
          if (matchingHold) {
            await shopifyClient.releaseFulfillmentHold(val.shop, shopRow.access_token, fo.id, [matchingHold.id]);
          }
        }
      }
      await shopifyClient.addOrderTags(val.shop, shopRow.access_token, val.order_id, ['addr-customer-fixed']);
    }

    const updated = db.markValidationFixed(val.shop, val.order_id, finalAddress);
    return { ok: true, validation: updated };
  }

  app.post('/api/extension/fix-address', async (req, res) => {
    const token = String(req.body.fixToken || '').trim();
    const val = token ? db.getValidationByToken(token) : null;
    if (!val) return res.status(404).json({ ok: false, error: 'Invalid or expired fix token.' });

    try {
      const outcome = await applyCustomerFix(val, req.body.address || {});
      if (!outcome.ok) return res.status(outcome.statusCode || 400).json(outcome);
      res.json(outcome);
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/fix/:token', (req, res) => {
    const val = db.getValidationByToken(req.params.token);
    if (!val) return res.status(404).send('<h2>Invalid or expired address fix link.</h2>');
    const a = val.originalAddress || {};
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Confirm Shipping Address - ${escapeHtml(val.order_name)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; }
    .card { max-width: 480px; margin: 32px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 24px; box-shadow: 0 4px 16px rgba(15,23,42,0.06); }
    h1 { font-size: 18px; margin: 0 0 8px; }
    p { font-size: 14px; color: #475569; margin: 0 0 16px; }
    label { display: block; font-size: 12px; font-weight: 600; margin: 10px 0 4px; }
    input { width: 100%; box-sizing: border-box; padding: 9px 10px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; }
    button { width: 100%; margin-top: 16px; padding: 11px; border: 0; border-radius: 8px; background: #1d4ed8; color: #fff; font-weight: 600; font-size: 14px; cursor: pointer; }
    .msg { margin-top: 12px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Update Shipping Address (${escapeHtml(val.order_name)})</h1>
    <p>Please confirm or add any missing apartment/unit details so your order ships without carrier delays.</p>
    <form id="fix-form">
      <label>Street Address (Line 1)</label>
      <input name="address1" value="${escapeHtml(a.address1)}" required />
      <label>Apartment, Suite, Unit (Line 2)</label>
      <input name="address2" value="${escapeHtml(a.address2)}" placeholder="Apt 4B, Suite 200..." />
      <label>City</label>
      <input name="city" value="${escapeHtml(a.city)}" required />
      <label>State / Province Code</label>
      <input name="provinceCode" value="${escapeHtml(a.provinceCode)}" />
      <label>Postal / ZIP Code</label>
      <input name="zip" value="${escapeHtml(a.zip)}" required />
      <label>Country Code</label>
      <input name="countryCode" value="${escapeHtml(a.countryCode || 'US')}" required />
      <button type="submit">Confirm &amp; Release Order</button>
      <div id="msg" class="msg"></div>
    </form>
  </div>
  <script>
    document.getElementById('fix-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const address = Object.fromEntries(fd.entries());
      const msg = document.getElementById('msg');
      msg.textContent = 'Validating address...';
      const r = await fetch('/api/extension/fix-address', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fixToken: ${JSON.stringify(val.fix_token)}, address })
      });
      const data = await r.json();
      if (data.ok) {
        msg.style.color = '#059669';
        msg.textContent = 'Address confirmed and fulfillment hold released!';
      } else {
        msg.style.color = '#dc2626';
        msg.textContent = data.error || 'Could not validate address.';
      }
    });
  </script>
</body>
</html>`);
  });

  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3080);
  const app = createApp();
  app.listen(port, () => {
    console.log(`Address Shield running on http://localhost:${port}`);
  });
}

module.exports = { createApp, isValidShopDomain };
