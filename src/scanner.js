'use strict';

const crypto = require('node:crypto');
const { validateAddress, decideAction } = require('./validator');
const { sendFixNotification } = require('./notifier');

function generateFixToken(shop, orderId, secret = process.env.TOKEN_SECRET || 'dev-address-shield-secret') {
  const nonce = crypto.randomBytes(8).toString('hex');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${shop}:${orderId}:${nonce}`)
    .digest('hex')
    .slice(0, 24);
  return `${nonce}.${sig}`;
}

async function processOrderWebhook({ shop, orderPayload, db, shopifyClient, validationOptions = {} }) {
  const shopRow = db.getShop(shop);
  if (!shopRow) {
    throw new Error(`Shop not installed: ${shop}`);
  }

  const orderId = String(orderPayload.id || orderPayload.admin_graphql_api_id || '').replace('gid://shopify/Order/', '');
  if (!orderId) {
    throw new Error('Order payload missing order ID.');
  }

  const shipping = orderPayload.shipping_address || orderPayload.shippingAddress;
  if (!shipping) {
    return { skipped: true, reason: 'No shipping address on order (digital/pickup).' };
  }

  const validation = await validateAddress(shipping, {
    provider: shopRow.provider || 'auto',
    ...validationOptions
  });

  const action = decideAction(validation, shopRow.rules);
  let holdApplied = false;
  let holdId = '';
  const holdHandle = shopRow.rules.holdHandle || 'address-shield-hold';

  if (shopifyClient && shopRow.access_token && shopRow.access_token !== 'demo-token') {
    try {
      await shopifyClient.addOrderTags(shop, shopRow.access_token, orderId, action.tags);
    } catch (err) {
      validation.messages.push(`Tagging warning: ${err.message}`);
    }

    if (action.shouldHold) {
      try {
        const fOrders = await shopifyClient.getOrderFulfillmentOrders(shop, shopRow.access_token, orderId);
        const openFo = fOrders.find((fo) => fo.status === 'OPEN' || fo.status === 'SCHEDULED');
        if (openFo) {
          const updatedFo = await shopifyClient.applyFulfillmentHold(shop, shopRow.access_token, openFo.id, {
            reason: 'INCORRECT_ADDRESS',
            reasonNotes: action.holdReason,
            handle: holdHandle
          });
          const createdHold = (updatedFo?.fulfillmentHolds || []).find((h) => h.handle === holdHandle);
          holdApplied = true;
          holdId = createdHold ? createdHold.id : '';
        }
      } catch (err) {
        validation.messages.push(`Fulfillment hold warning: ${err.message}`);
      }
    }
  } else if (action.shouldHold) {
    holdApplied = true;
    holdId = 'simulated-local-hold';
  }

  const fixToken = generateFixToken(shop, orderId);
  const saved = db.upsertValidation({
    shop,
    orderId,
    orderName: orderPayload.name || `#${orderId}`,
    customerEmail: orderPayload.email || orderPayload.contact_email || '',
    originalAddress: validation.originalAddress,
    normalizedAddress: validation.normalizedAddress,
    status: validation.status,
    issueCodes: validation.issueCodes,
    rdi: validation.rdi,
    holdApplied,
    holdId,
    holdHandle,
    provider: validation.provider,
    fixToken
  });

  db.incrementValidationsUsed(shop);

  let notification = { sent: false, reason: 'No hold or customer email.' };
  const customerEmail = orderPayload.email || orderPayload.contact_email || '';
  if (action.shouldHold && shopRow.rules.notifyCustomerOnHold !== false && customerEmail) {
    const appUrl = (process.env.APP_URL || '').replace(/\/+$/, '');
    const fixUrl = appUrl ? `${appUrl}/fix/${fixToken}` : `/fix/${fixToken}`;
    try {
      notification = await sendFixNotification({
        to: customerEmail,
        orderName: orderPayload.name || `#${orderId}`,
        fixUrl,
        reason: action.holdReason,
        ...(validationOptions.notifierOptions || {})
      });
    } catch (err) {
      notification = { sent: false, error: err.message };
    }
  }

  return { skipped: false, validation: saved, action, notification };
}

async function scanHistoricalOrders({ shop, orders, db, rules = {}, validationOptions = {} }) {
  let flaggedOrders = 0;
  let missingUnitCount = 0;
  let poBoxCount = 0;
  let invalidCount = 0;
  let residentialCount = 0;
  let estimatedRiskUsd = 0;
  const details = [];

  for (const order of orders || []) {
    const shipping = order.shippingAddress || order.shipping_address;
    if (!shipping) continue;

    const result = await validateAddress(shipping, {
      provider: 'rules',
      ...validationOptions
    });
    const action = decideAction(result, rules);
    const codes = result.issueCodes || [];

    const hasMissingUnit = codes.includes('MISSING_UNIT') || codes.includes('UNCONFIRMED_UNIT');
    const hasPoBox = codes.includes('PO_BOX');
    const hasInvalid = result.status === 'INVALID';
    const isRes = result.rdi === 'RESIDENTIAL';

    if (hasMissingUnit) missingUnitCount += 1;
    if (hasPoBox) poBoxCount += 1;
    if (hasInvalid) invalidCount += 1;
    if (isRes) residentialCount += 1;

    if (codes.length > 0 || isRes) {
      flaggedOrders += 1;
      estimatedRiskUsd += action.riskEstimateUsd;
      if (details.length < 25) {
        details.push({
          orderName: order.name || order.id,
          createdAt: order.createdAt || '',
          status: result.status,
          issueCodes: codes,
          rdi: result.rdi,
          riskEstimateUsd: action.riskEstimateUsd
        });
      }
    }
  }

  return db.saveScanReport({
    shop,
    scannedOrders: (orders || []).length,
    flaggedOrders,
    missingUnitCount,
    poBoxCount,
    invalidCount,
    residentialCount,
    estimatedRiskUsd: Number(estimatedRiskUsd.toFixed(2)),
    details
  });
}

module.exports = {
  generateFixToken,
  processOrderWebhook,
  scanHistoricalOrders
};
