'use strict';

const PO_BOX_REGEX = /\b(p\.?\s*o\.?\s*box|post\s+office\s+box|apo|fpo|dpo)\b/i;
const US_ZIP_REGEX = /^\d{5}(-\d{4})?$/;
const UNIT_KEYWORD_WITHOUT_NUM_REGEX = /\b(apt|apartment|suite|ste|unit|bldg|floor|fl|rm|room)\s*$/i;

function normalizeInputAddress(raw) {
  const a = raw && typeof raw === 'object' ? raw : {};
  return {
    firstName: String(a.firstName ?? a.first_name ?? '').trim(),
    lastName: String(a.lastName ?? a.last_name ?? '').trim(),
    company: String(a.company ?? '').trim(),
    address1: String(a.address1 ?? '').trim(),
    address2: String(a.address2 ?? '').trim(),
    city: String(a.city ?? '').trim(),
    provinceCode: String(a.provinceCode ?? a.province_code ?? a.province ?? '').trim(),
    zip: String(a.zip ?? '').trim(),
    countryCode: String(a.countryCode ?? a.country_code ?? a.country ?? 'US').trim().toUpperCase(),
    phone: String(a.phone ?? '').trim()
  };
}

function runDeterministicChecks(rawAddr) {
  const addr = normalizeInputAddress(rawAddr);
  const issueCodes = [];
  const messages = [];

  if (!addr.address1) {
    issueCodes.push('MISSING_ADDRESS1');
    messages.push('Street address line 1 is empty.');
  }
  if (!addr.city) {
    issueCodes.push('MISSING_CITY');
    messages.push('City is missing.');
  }
  if (!addr.zip) {
    issueCodes.push('MISSING_POSTAL');
    messages.push('Postal/ZIP code is missing.');
  }
  if (!addr.countryCode) {
    issueCodes.push('MISSING_COUNTRY');
    messages.push('Country code is missing.');
  }

  const combinedLines = `${addr.address1} ${addr.address2}`.trim();
  if (PO_BOX_REGEX.test(combinedLines)) {
    issueCodes.push('PO_BOX');
    messages.push('Address is a P.O. Box / APO / FPO (blocked by express ground/air carriers).');
  }

  if (addr.address1 && !/\d/.test(addr.address1) && !issueCodes.includes('PO_BOX')) {
    issueCodes.push('MISSING_HOUSE_NUMBER');
    messages.push('Street address appears to be missing a building/house number.');
  }

  if (addr.address1.length > 35 || addr.address2.length > 35) {
    issueCodes.push('LINE_TOO_LONG');
    messages.push('Address line exceeds 35 characters and may be truncated on carrier labels.');
  }

  if (addr.countryCode === 'US' && addr.zip && !US_ZIP_REGEX.test(addr.zip)) {
    issueCodes.push('INVALID_US_ZIP');
    messages.push('US ZIP code format is invalid (expected 5 or 9 digits).');
  }

  if (UNIT_KEYWORD_WITHOUT_NUM_REGEX.test(addr.address1) && !addr.address2) {
    issueCodes.push('MISSING_UNIT');
    messages.push('Address mentions a unit/apartment keyword without a unit number.');
  }

  return { addr, issueCodes, messages };
}

async function validateWithSmarty(addr, { authId, authToken, fetchImpl = fetch }) {
  const params = new URLSearchParams({
    'auth-id': authId,
    'auth-token': authToken,
    street: addr.address1,
    street2: addr.address2,
    city: addr.city,
    state: addr.provinceCode,
    zipcode: addr.zip,
    candidates: '1',
    match: 'strict'
  });

  const url = `https://us-street.api.smarty.com/street-address?${params.toString()}`;
  const res = await fetchImpl(url, { method: 'GET', headers: { Accept: 'application/json' } });
  if (!res.ok) {
    throw new Error(`Smarty API HTTP ${res.status}`);
  }
  const data = await res.json();
  if (!Array.isArray(data) || data.length === 0) {
    return {
      provider: 'smarty',
      dpv: 'N',
      rdi: 'UNKNOWN',
      issueCodes: ['INVALID_ADDRESS'],
      messages: ['USPS/Smarty could not confirm this street address.'],
      normalizedAddress: null
    };
  }

  const candidate = data[0];
  const analysis = candidate.analysis || {};
  const meta = candidate.metadata || {};
  const comp = candidate.components || {};
  const dpv = String(analysis.dpv_match_code || '').toUpperCase();
  const rawRdi = String(meta.rdi || 'UNKNOWN').toUpperCase();
  const rdi = rawRdi === 'RESIDENTIAL' || rawRdi === 'COMMERCIAL' ? rawRdi : 'UNKNOWN';

  const issueCodes = [];
  const messages = [];
  if (dpv === 'D') {
    issueCodes.push('MISSING_UNIT');
    messages.push('DPV=D: Address requires a secondary apartment/suite/unit number.');
  } else if (dpv === 'S') {
    issueCodes.push('UNCONFIRMED_UNIT');
    messages.push('DPV=S: Secondary unit number could not be confirmed.');
  } else if (dpv === 'N' || !dpv) {
    issueCodes.push('INVALID_ADDRESS');
    messages.push('DPV=N: Address failed USPS delivery point validation.');
  }

  if (meta.record_type === 'P') {
    issueCodes.push('PO_BOX');
  }

  const zip = comp.plus4_code ? `${comp.zipcode}-${comp.plus4_code}` : (comp.zipcode || addr.zip);
  const normalizedAddress = {
    firstName: addr.firstName,
    lastName: addr.lastName,
    company: addr.company,
    address1: candidate.delivery_line_1 || addr.address1,
    address2: candidate.delivery_line_2 || addr.address2,
    city: comp.city_name || addr.city,
    provinceCode: comp.state_abbreviation || addr.provinceCode,
    zip,
    countryCode: 'US',
    phone: addr.phone
  };

  return {
    provider: 'smarty',
    dpv,
    rdi,
    issueCodes,
    messages,
    normalizedAddress
  };
}

async function validateWithGoogle(addr, { apiKey, fetchImpl = fetch }) {
  const url = `https://addressvalidation.googleapis.com/v1:validateAddress?key=${encodeURIComponent(apiKey)}`;
  const body = {
    address: {
      regionCode: addr.countryCode || 'US',
      locality: addr.city || undefined,
      administrativeArea: addr.provinceCode || undefined,
      postalCode: addr.zip || undefined,
      addressLines: [addr.address1, addr.address2].filter(Boolean)
    },
    enableUspsCass: addr.countryCode === 'US'
  };

  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    throw new Error(`Google Address Validation HTTP ${res.status}`);
  }
  const json = await res.json();
  const result = json.result || {};
  const verdict = result.verdict || {};
  const uspsData = result.uspsData || {};
  const postal = (result.address && result.address.postalAddress) || {};

  const issueCodes = [];
  const messages = [];
  const dpv = String(uspsData.dpvConfirmation || '').toUpperCase();

  if (dpv === 'D') {
    issueCodes.push('MISSING_UNIT');
    messages.push('USPS CASS: Missing apartment, suite, or unit number.');
  } else if (dpv === 'S') {
    issueCodes.push('UNCONFIRMED_UNIT');
    messages.push('USPS CASS: Provided unit/suite number is unconfirmed.');
  } else if (dpv === 'N') {
    issueCodes.push('INVALID_ADDRESS');
    messages.push('USPS CASS: Undeliverable primary street address.');
  } else if (verdict.hasUnconfirmedComponents || !verdict.addressComplete) {
    issueCodes.push('UNCONFIRMED_ADDRESS');
    messages.push('Address has unconfirmed or incomplete components.');
  }

  if (uspsData.poBox) {
    issueCodes.push('PO_BOX');
  }

  const lines = Array.isArray(postal.addressLines) ? postal.addressLines : [];
  const normalizedAddress = lines.length > 0 ? {
    firstName: addr.firstName,
    lastName: addr.lastName,
    company: addr.company,
    address1: lines[0] || addr.address1,
    address2: lines[1] || '',
    city: postal.locality || addr.city,
    provinceCode: postal.administrativeArea || addr.provinceCode,
    zip: postal.postalCode || addr.zip,
    countryCode: postal.regionCode || addr.countryCode,
    phone: addr.phone
  } : null;

  return {
    provider: 'google',
    dpv: dpv || null,
    rdi: uspsData.commercialDeliveryIndicator === 'Y' ? 'COMMERCIAL' : 'UNKNOWN',
    issueCodes,
    messages,
    normalizedAddress
  };
}

function mergeIssues(baseCodes, baseMessages, extraCodes, extraMessages) {
  const codeSet = new Set([...(baseCodes || []), ...(extraCodes || [])]);
  const msgSet = new Set([...(baseMessages || []), ...(extraMessages || [])]);
  return {
    issueCodes: Array.from(codeSet),
    messages: Array.from(msgSet)
  };
}

function classifyStatus(issueCodes) {
  const hardInvalid = ['MISSING_ADDRESS1', 'MISSING_CITY', 'MISSING_POSTAL', 'MISSING_COUNTRY', 'MISSING_HOUSE_NUMBER', 'INVALID_US_ZIP', 'INVALID_ADDRESS'];
  if (issueCodes.some((c) => hardInvalid.includes(c))) return 'INVALID';
  if (issueCodes.length > 0) return 'WARNING';
  return 'VALID';
}

async function validateAddress(rawAddr, options = {}) {
  const { addr, issueCodes: detCodes, messages: detMsgs } = runDeterministicChecks(rawAddr);
  const providerPref = options.provider || process.env.ADDRESS_PROVIDER || 'auto';
  const smartyId = options.smartyAuthId ?? process.env.SMARTY_AUTH_ID ?? '';
  const smartyToken = options.smartyAuthToken ?? process.env.SMARTY_AUTH_TOKEN ?? '';
  const googleKey = options.googleApiKey ?? process.env.GOOGLE_ADDRESS_VALIDATION_API_KEY ?? '';
  const fetchImpl = options.fetchImpl || fetch;

  let apiResult = null;
  let apiError = null;

  const canSmarty = Boolean(smartyId && smartyToken && addr.countryCode === 'US');
  const canGoogle = Boolean(googleKey);

  try {
    if ((providerPref === 'smarty' || (providerPref === 'auto' && canSmarty)) && canSmarty) {
      apiResult = await validateWithSmarty(addr, { authId: smartyId, authToken: smartyToken, fetchImpl });
    } else if ((providerPref === 'google' || providerPref === 'auto') && canGoogle) {
      apiResult = await validateWithGoogle(addr, { apiKey: googleKey, fetchImpl });
    }
  } catch (err) {
    apiError = err.message;
  }

  const merged = mergeIssues(
    detCodes,
    detMsgs,
    apiResult ? apiResult.issueCodes : [],
    apiResult ? apiResult.messages : []
  );

  if (apiError) {
    merged.messages.push(`External API fallback (${apiError}); deterministic rules applied.`);
  }

  const status = classifyStatus(merged.issueCodes);

  return {
    originalAddress: addr,
    normalizedAddress: apiResult ? apiResult.normalizedAddress : null,
    status,
    issueCodes: merged.issueCodes,
    messages: merged.messages,
    rdi: apiResult ? apiResult.rdi : 'UNKNOWN',
    dpv: apiResult ? apiResult.dpv : null,
    provider: apiResult ? apiResult.provider : 'rules'
  };
}

function decideAction(validationResult, rules = {}) {
  const codes = validationResult.issueCodes || [];
  const tags = [];
  let shouldHold = false;
  let holdReason = '';

  const isInvalid = validationResult.status === 'INVALID' || codes.includes('UNCONFIRMED_ADDRESS');
  const isMissingUnit = codes.includes('MISSING_UNIT') || codes.includes('UNCONFIRMED_UNIT');
  const isPoBox = codes.includes('PO_BOX');

  if (isInvalid && rules.autoHoldInvalid !== false) {
    shouldHold = true;
    holdReason = 'Invalid or undeliverable shipping address detected.';
  } else if (isMissingUnit && rules.autoHoldMissingUnit !== false) {
    shouldHold = true;
    holdReason = 'Apartment, suite, or unit number missing/unconfirmed.';
  } else if (isPoBox && rules.autoHoldPoBox === true) {
    shouldHold = true;
    holdReason = 'P.O. Box detected (carrier restriction rule enabled).';
  }

  if (isInvalid) tags.push('addr-invalid');
  if (isMissingUnit) tags.push('addr-missing-unit');
  if (isPoBox) tags.push('addr-pobox');
  if (codes.includes('LINE_TOO_LONG')) tags.push('addr-line-too-long');
  if (validationResult.status === 'VALID') tags.push('addr-verified');
  if (rules.tagResidentialSurcharge !== false && validationResult.rdi === 'RESIDENTIAL') {
    tags.push('surcharge-residential');
  } else if (validationResult.rdi === 'COMMERCIAL') {
    tags.push('addr-commercial');
  }

  const correctionEst = Number(rules.correctionFeeEstimateUsd || 25.5);
  const resEst = Number(rules.residentialFeeEstimateUsd || 6.5);
  let riskEstimateUsd = 0;
  if (isInvalid || isMissingUnit) riskEstimateUsd += correctionEst;
  if (validationResult.rdi === 'RESIDENTIAL') riskEstimateUsd += resEst;

  return {
    shouldHold,
    holdReason,
    tags,
    riskEstimateUsd: Number(riskEstimateUsd.toFixed(2))
  };
}

module.exports = {
  normalizeInputAddress,
  runDeterministicChecks,
  validateWithSmarty,
  validateWithGoogle,
  validateAddress,
  decideAction
};
