'use strict';

const crypto = require('node:crypto');

const DEFAULT_API_VERSION = process.env.SHOPIFY_API_VERSION || '2026-10';

function timingSafeEqualHexOrUtf8(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyShopifyWebhookHmac(rawBody, hmacHeader, apiSecret = process.env.SHOPIFY_API_SECRET) {
  if (!rawBody || !hmacHeader || !apiSecret) return false;
  const digest = crypto
    .createHmac('sha256', apiSecret)
    .update(rawBody)
    .digest('base64');
  return timingSafeEqualHexOrUtf8(digest, hmacHeader);
}

function verifyShopifyOAuthHmac(query, apiSecret = process.env.SHOPIFY_API_SECRET) {
  if (!query || !query.hmac || !apiSecret) return false;
  const pairs = Object.keys(query)
    .filter((k) => k !== 'hmac' && k !== 'signature')
    .sort()
    .map((k) => `${k}=${Array.isArray(query[k]) ? query[k].join(',') : query[k]}`);
  const message = pairs.join('&');
  const digest = crypto.createHmac('sha256', apiSecret).update(message).digest('hex');
  return timingSafeEqualHexOrUtf8(digest, query.hmac);
}

function verifyShopifyAppProxyHmac(query, apiSecret = process.env.SHOPIFY_API_SECRET) {
  if (!query || !query.signature || !apiSecret) return false;
  const message = Object.keys(query)
    .filter((k) => k !== 'signature')
    .sort()
    .map((k) => `${k}=${Array.isArray(query[k]) ? query[k].join(',') : query[k]}`)
    .join('');
  const digest = crypto.createHmac('sha256', apiSecret).update(message).digest('hex');
  return timingSafeEqualHexOrUtf8(digest, query.signature);
}

function toOrderGid(orderId) {
  const s = String(orderId || '');
  return s.startsWith('gid://') ? s : `gid://shopify/Order/${s}`;
}

function createShopifyClient({ apiVersion = DEFAULT_API_VERSION, fetchImpl = fetch } = {}) {
  async function graphql(shop, accessToken, query, variables = {}) {
    if (!shop || !accessToken) {
      throw new Error('Missing Shopify shop domain or access token.');
    }
    const url = `https://${shop}/admin/api/${apiVersion}/graphql.json`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Shopify-Access-Token': accessToken
      },
      body: JSON.stringify({ query, variables })
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(`Shopify GraphQL HTTP ${res.status}: ${txt.slice(0, 200)}`);
    }
    const json = await res.json();
    if (Array.isArray(json.errors) && json.errors.length > 0) {
      throw new Error(`Shopify GraphQL error: ${json.errors.map((e) => e.message).join('; ')}`);
    }
    return json.data;
  }

  return {
    graphql,

    async getOrderFulfillmentOrders(shop, accessToken, orderId) {
      const data = await graphql(
        shop,
        accessToken,
        `query getFulfillmentOrders($id: ID!) {
          order(id: $id) {
            id
            name
            fulfillmentOrders(first: 10) {
              nodes {
                id
                status
                fulfillmentHolds {
                  id
                  handle
                  reason
                  heldByRequestingApp
                }
              }
            }
          }
        }`,
        { id: toOrderGid(orderId) }
      );
      return data?.order?.fulfillmentOrders?.nodes || [];
    },

    async applyFulfillmentHold(shop, accessToken, fulfillmentOrderId, { reason = 'INCORRECT_ADDRESS', reasonNotes, handle = 'address-shield-hold' }) {
      const data = await graphql(
        shop,
        accessToken,
        `mutation fulfillmentOrderHold($input: FulfillmentOrderHoldInput!) {
          fulfillmentOrderHold(input: $input) {
            fulfillmentOrder {
              id
              status
              fulfillmentHolds {
                id
                handle
                reason
                reasonNotes
                heldByRequestingApp
              }
            }
            userErrors {
              field
              message
            }
          }
        }`,
        {
          input: {
            fulfillmentOrderId,
            reason,
            reasonNotes: reasonNotes || 'Address validation flagged a delivery issue.',
            handle
          }
        }
      );
      const res = data?.fulfillmentOrderHold;
      if (res?.userErrors?.length) {
        throw new Error(res.userErrors.map((e) => e.message).join('; '));
      }
      return res?.fulfillmentOrder || null;
    },

    async releaseFulfillmentHold(shop, accessToken, fulfillmentOrderId, holdIds = []) {
      const data = await graphql(
        shop,
        accessToken,
        `mutation fulfillmentOrderReleaseHold($id: ID!, $holdIds: [ID!]) {
          fulfillmentOrderReleaseHold(id: $id, holdIds: $holdIds) {
            fulfillmentOrder {
              id
              status
            }
            userErrors {
              field
              message
            }
          }
        }`,
        {
          id: fulfillmentOrderId,
          holdIds: holdIds.length ? holdIds : undefined
        }
      );
      const res = data?.fulfillmentOrderReleaseHold;
      if (res?.userErrors?.length) {
        throw new Error(res.userErrors.map((e) => e.message).join('; '));
      }
      return res?.fulfillmentOrder || null;
    },

    async addOrderTags(shop, accessToken, orderId, tags) {
      const cleanTags = (tags || []).filter(Boolean);
      if (!cleanTags.length) return null;
      const data = await graphql(
        shop,
        accessToken,
        `mutation tagsAdd($id: ID!, $tags: [String!]!) {
          tagsAdd(id: $id, tags: $tags) {
            node { id }
            userErrors { field message }
          }
        }`,
        { id: toOrderGid(orderId), tags: cleanTags }
      );
      const res = data?.tagsAdd;
      if (res?.userErrors?.length) {
        throw new Error(res.userErrors.map((e) => e.message).join('; '));
      }
      return res?.node || null;
    },

    async updateOrderShippingAddress(shop, accessToken, orderId, shippingAddress) {
      const data = await graphql(
        shop,
        accessToken,
        `mutation orderUpdate($input: OrderInput!) {
          orderUpdate(input: $input) {
            order {
              id
              shippingAddress {
                firstName
                lastName
                address1
                address2
                city
                provinceCode
                zip
                countryCode
              }
            }
            userErrors {
              field
              message
            }
          }
        }`,
        {
          input: {
            id: toOrderGid(orderId),
            shippingAddress: {
              firstName: shippingAddress.firstName || undefined,
              lastName: shippingAddress.lastName || undefined,
              company: shippingAddress.company || undefined,
              address1: shippingAddress.address1,
              address2: shippingAddress.address2 || undefined,
              city: shippingAddress.city,
              provinceCode: shippingAddress.provinceCode || undefined,
              zip: shippingAddress.zip,
              countryCode: shippingAddress.countryCode,
              phone: shippingAddress.phone || undefined
            }
          }
        }
      );
      const res = data?.orderUpdate;
      if (res?.userErrors?.length) {
        throw new Error(res.userErrors.map((e) => e.message).join('; '));
      }
      return res?.order || null;
    },

    async fetchRecentOrders(shop, accessToken, days = 30, limit = 50) {
      const since = new Date(Date.now() - days * 86400 * 1000).toISOString();
      const data = await graphql(
        shop,
        accessToken,
        `query recentOrders($first: Int!, $query: String!) {
          orders(first: $first, sortKey: CREATED_AT, reverse: true, query: $query) {
            nodes {
              id
              name
              createdAt
              email
              shippingAddress {
                firstName
                lastName
                company
                address1
                address2
                city
                provinceCode
                zip
                countryCode
                phone
              }
            }
          }
        }`,
        { first: Math.min(Number(limit) || 50, 100), query: `created_at:>=${since}` }
      );
      return data?.orders?.nodes || [];
    },

    async createAppSubscription(shop, accessToken, { name, priceUsd, returnUrl, test = true }) {
      const data = await graphql(
        shop,
        accessToken,
        `mutation appSubscriptionCreate($name: String!, $lineItems: [AppSubscriptionLineItemInput!]!, $returnUrl: URL!, $test: Boolean) {
          appSubscriptionCreate(name: $name, returnUrl: $returnUrl, test: $test, lineItems: $lineItems) {
            appSubscription { id status }
            confirmationUrl
            userErrors { field message }
          }
        }`,
        {
          name,
          returnUrl,
          test,
          lineItems: [
            {
              plan: {
                appRecurringPricingDetails: {
                  price: { amount: Number(priceUsd), currencyCode: 'USD' },
                  interval: 'EVERY_30_DAYS'
                }
              }
            }
          ]
        }
      );
      const res = data?.appSubscriptionCreate;
      if (res?.userErrors?.length) {
        throw new Error(res.userErrors.map((e) => e.message).join('; '));
      }
      return res;
    }
  };
}

module.exports = {
  verifyShopifyWebhookHmac,
  verifyShopifyOAuthHmac,
  verifyShopifyAppProxyHmac,
  createShopifyClient,
  toOrderGid
};
