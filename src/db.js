'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const DEFAULT_RULES = {
  autoHoldInvalid: true,
  autoHoldMissingUnit: true,
  autoHoldPoBox: false,
  tagResidentialSurcharge: true,
  notifyCustomerOnHold: true,
  holdHandle: 'address-shield-hold',
  correctionFeeEstimateUsd: 25.5,
  residentialFeeEstimateUsd: 6.5
};

const PLAN_LIMITS = {
  free: { name: 'Free Audit', priceUsd: 0, monthlyLimit: 25 },
  starter: { name: 'Starter', priceUsd: 19, monthlyLimit: 400 },
  growth: { name: 'Growth', priceUsd: 49, monthlyLimit: 1500 },
  pro: { name: 'Pro / Plus', priceUsd: 99, monthlyLimit: 4000 }
};

function createDb(dbPath = process.env.DB_PATH || './data/address-shield.sqlite') {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(path.resolve(dbPath));
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS shops (
      shop TEXT PRIMARY KEY,
      access_token TEXT NOT NULL,
      scope TEXT DEFAULT '',
      plan_tier TEXT NOT NULL DEFAULT 'free',
      subscription_id TEXT DEFAULT '',
      validations_used INTEGER NOT NULL DEFAULT 0,
      billing_cycle_start TEXT NOT NULL,
      provider TEXT NOT NULL DEFAULT 'auto',
      rules_json TEXT NOT NULL,
      installed_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS validations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      shop TEXT NOT NULL,
      order_id TEXT NOT NULL,
      order_name TEXT DEFAULT '',
      customer_email TEXT DEFAULT '',
      original_address_json TEXT NOT NULL,
      normalized_address_json TEXT,
      status TEXT NOT NULL,
      issue_codes_json TEXT NOT NULL,
      rdi TEXT DEFAULT 'UNKNOWN',
      hold_applied INTEGER NOT NULL DEFAULT 0,
      hold_id TEXT DEFAULT '',
      hold_handle TEXT DEFAULT '',
      provider TEXT NOT NULL,
      fix_token TEXT NOT NULL,
      fixed_at TEXT,
      created_at TEXT NOT NULL,
      UNIQUE(shop, order_id)
    );

    CREATE INDEX IF NOT EXISTS idx_validations_shop_created ON validations(shop, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_validations_fix_token ON validations(fix_token);

    CREATE TABLE IF NOT EXISTS scan_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      shop TEXT NOT NULL,
      scanned_orders INTEGER NOT NULL,
      flagged_orders INTEGER NOT NULL,
      missing_unit_count INTEGER NOT NULL,
      po_box_count INTEGER NOT NULL,
      invalid_count INTEGER NOT NULL,
      residential_count INTEGER NOT NULL,
      estimated_risk_usd REAL NOT NULL,
      details_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  function safeParse(raw, fallback) {
    try {
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  return {
    DEFAULT_RULES,
    PLAN_LIMITS,
    close() {
      db.close();
    },
    upsertShop({ shop, accessToken, scope = '', planTier = 'free', provider = 'auto', rules = DEFAULT_RULES }) {
      const now = new Date().toISOString();
      const mergedRules = JSON.stringify({ ...DEFAULT_RULES, ...(rules || {}) });
      const stmt = db.prepare(`
        INSERT INTO shops (shop, access_token, scope, plan_tier, billing_cycle_start, provider, rules_json, installed_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(shop) DO UPDATE SET
          access_token = excluded.access_token,
          scope = excluded.scope,
          updated_at = excluded.updated_at
      `);
      stmt.run(shop, accessToken, scope, planTier, now, provider, mergedRules, now, now);
      return this.getShop(shop);
    },
    getShop(shop) {
      const row = db.prepare('SELECT * FROM shops WHERE shop = ?').get(shop);
      if (!row) return null;
      const plan = PLAN_LIMITS[row.plan_tier] || PLAN_LIMITS.free;
      return {
        ...row,
        rules: { ...DEFAULT_RULES, ...safeParse(row.rules_json, {}) },
        plan
      };
    },
    updateShopRules(shop, rulesPatch) {
      const existing = this.getShop(shop);
      if (!existing) return null;
      const next = { ...existing.rules, ...(rulesPatch || {}) };
      const now = new Date().toISOString();
      db.prepare('UPDATE shops SET rules_json = ?, updated_at = ? WHERE shop = ?')
        .run(JSON.stringify(next), now, shop);
      return this.getShop(shop);
    },
    updateShopPlan(shop, planTier, subscriptionId = '') {
      const tier = PLAN_LIMITS[planTier] ? planTier : 'free';
      const now = new Date().toISOString();
      db.prepare('UPDATE shops SET plan_tier = ?, subscription_id = ?, updated_at = ? WHERE shop = ?')
        .run(tier, subscriptionId, now, shop);
      return this.getShop(shop);
    },
    incrementValidationsUsed(shop) {
      const now = new Date().toISOString();
      db.prepare('UPDATE shops SET validations_used = validations_used + 1, updated_at = ? WHERE shop = ?')
        .run(now, shop);
    },
    deleteShopData(shop) {
      db.prepare('DELETE FROM validations WHERE shop = ?').run(shop);
      db.prepare('DELETE FROM scan_reports WHERE shop = ?').run(shop);
      db.prepare('DELETE FROM shops WHERE shop = ?').run(shop);
    },
    redactCustomer(shop, email) {
      if (!email) return 0;
      const res = db.prepare(`
        UPDATE validations
        SET customer_email = '[redacted]',
            original_address_json = '{}',
            normalized_address_json = '{}'
        WHERE shop = ? AND LOWER(customer_email) = LOWER(?)
      `).run(shop, email);
      return res.changes || 0;
    },
    upsertValidation(record) {
      const now = new Date().toISOString();
      const stmt = db.prepare(`
        INSERT INTO validations (
          shop, order_id, order_name, customer_email,
          original_address_json, normalized_address_json,
          status, issue_codes_json, rdi,
          hold_applied, hold_id, hold_handle,
          provider, fix_token, fixed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(shop, order_id) DO UPDATE SET
          normalized_address_json = excluded.normalized_address_json,
          status = excluded.status,
          issue_codes_json = excluded.issue_codes_json,
          rdi = excluded.rdi,
          hold_applied = excluded.hold_applied,
          hold_id = excluded.hold_id,
          hold_handle = excluded.hold_handle,
          provider = excluded.provider,
          fixed_at = excluded.fixed_at
      `);
      stmt.run(
        record.shop,
        String(record.orderId),
        record.orderName || '',
        record.customerEmail || '',
        JSON.stringify(record.originalAddress || {}),
        record.normalizedAddress ? JSON.stringify(record.normalizedAddress) : null,
        record.status,
        JSON.stringify(record.issueCodes || []),
        record.rdi || 'UNKNOWN',
        record.holdApplied ? 1 : 0,
        record.holdId || '',
        record.holdHandle || '',
        record.provider || 'rules',
        record.fixToken,
        record.fixedAt || null,
        now
      );
      return this.getValidationByOrder(record.shop, record.orderId);
    },
    getValidationByOrder(shop, orderId) {
      const row = db.prepare('SELECT * FROM validations WHERE shop = ? AND order_id = ?').get(shop, String(orderId));
      if (!row) return null;
      return {
        ...row,
        holdApplied: Boolean(row.hold_applied),
        originalAddress: safeParse(row.original_address_json, {}),
        normalizedAddress: safeParse(row.normalized_address_json, null),
        issueCodes: safeParse(row.issue_codes_json, [])
      };
    },
    getValidationByToken(fixToken) {
      const row = db.prepare('SELECT * FROM validations WHERE fix_token = ?').get(fixToken);
      if (!row) return null;
      return {
        ...row,
        holdApplied: Boolean(row.hold_applied),
        originalAddress: safeParse(row.original_address_json, {}),
        normalizedAddress: safeParse(row.normalized_address_json, null),
        issueCodes: safeParse(row.issue_codes_json, [])
      };
    },
    listValidations(shop, limit = 50) {
      const rows = db.prepare('SELECT * FROM validations WHERE shop = ? ORDER BY id DESC LIMIT ?').all(shop, limit);
      return rows.map((row) => ({
        ...row,
        holdApplied: Boolean(row.hold_applied),
        originalAddress: safeParse(row.original_address_json, {}),
        normalizedAddress: safeParse(row.normalized_address_json, null),
        issueCodes: safeParse(row.issue_codes_json, [])
      }));
    },
    markValidationFixed(shop, orderId, updatedAddress) {
      const now = new Date().toISOString();
      db.prepare(`
        UPDATE validations
        SET status = 'FIXED',
            normalized_address_json = ?,
            hold_applied = 0,
            fixed_at = ?
        WHERE shop = ? AND order_id = ?
      `).run(JSON.stringify(updatedAddress), now, shop, String(orderId));
      return this.getValidationByOrder(shop, orderId);
    },
    saveScanReport(report) {
      const now = new Date().toISOString();
      db.prepare(`
        INSERT INTO scan_reports (
          shop, scanned_orders, flagged_orders,
          missing_unit_count, po_box_count, invalid_count, residential_count,
          estimated_risk_usd, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        report.shop,
        report.scannedOrders,
        report.flaggedOrders,
        report.missingUnitCount,
        report.poBoxCount,
        report.invalidCount,
        report.residentialCount,
        report.estimatedRiskUsd,
        JSON.stringify(report.details || []),
        now
      );
      return this.getLatestScanReport(report.shop);
    },
    getLatestScanReport(shop) {
      const row = db.prepare('SELECT * FROM scan_reports WHERE shop = ? ORDER BY id DESC LIMIT 1').get(shop);
      if (!row) return null;
      return {
        ...row,
        details: safeParse(row.details_json, [])
      };
    }
  };
}

module.exports = {
  createDb,
  DEFAULT_RULES,
  PLAN_LIMITS
};
