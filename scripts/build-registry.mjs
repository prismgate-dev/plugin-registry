import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(ROOT_DIR, 'assets');
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const PUBLIC_KEY_PATH = path.join(ROOT_DIR, 'public-key.pem');

const KEY_ID = 'prismgate-official-2026';
const SCHEMA_VERSION = 3;
const OFFICIAL_ORG = 'prismgate-dev';
const OFFICIAL_REPO_RE = /^prismgate-dev\/prismgate-plugin-([a-z][a-z0-9-]{1,62})$/;
const SAFE_REPO_FULLNAME_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA40_RE = /^[a-f0-9]{40}$/;
const PLUGIN_ID_RE = /^[a-z][a-z0-9-]{1,62}$/;
const RESERVED_IDS_RE = /^(?:auto|group|openai-http|node-stdio|constructor|prototype|con|prn|aux|nul|com\d|lpt\d)$/;
const SEMVER_RE = /^\d+\.\d+\.\d+$/;
const HOST_VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const RESERVED_SEG = /^(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?$/i;
const HOST_PATTERN = /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const CLI_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/;
const ENV_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;
const VERSION_ARG_PATTERN = /^[A-Za-z0-9._:/-]{1,40}$/;
const PACKAGE_NAME_PATTERN = /^(?:@[a-z0-9][a-z0-9._-]{0,63}\/)?[A-Za-z0-9][A-Za-z0-9._-]{0,100}$/;

const ALLOWED_CAPABILITIES = ['text', 'image', 'video', 'music', 'speech', 'audio', 'transcribe', 'web', 'build'];
const ALLOWED_PLUGIN_KINDS = new Set(['provider', 'theme', 'middleware', 'panel']);
const INSTALL_MANAGERS = new Set(['pip', 'npm', 'uv']);
const REGISTRY_TYPES = new Set(['pypi', 'npm']);

const UNSAFE_SVG_RE =
  /<script\b|<foreignObject\b|<iframe\b|<object\b|<embed\b|\bon[a-z]+\s*=|javascript:|data:|(?:xlink:)?href\s*=\s*["']?\s*(?:https?:|\/\/|javascript:)/i;

const IGNORED_DOC_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'github.com',
  'www.github.com',
  'raw.githubusercontent.com',
  'api.github.com',
  'w3.org',
  'www.w3.org',
  'example.com',
  'www.example.com',
  'example.org',
  'example.net',
  'developer.mozilla.org',
  'nodejs.org',
  'npmjs.com',
  'www.npmjs.com',
]);

const GITHUB_TOKEN = (process.env.GITHUB_TOKEN || '').trim();

function ghHeaders(extra = {}) {
  return {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'PrismGate-Registry',
    'X-GitHub-Api-Version': '2022-11-28',
    ...(GITHUB_TOKEN ? { Authorization: `Bearer ${GITHUB_TOKEN}` } : {}),
    ...extra,
  };
}

async function fetchBuffer(url, maxBytes = 262144, isGitHubApi = false) {
  const headers = isGitHubApi
    ? ghHeaders()
    : { 'User-Agent': 'PrismGate-Registry', 'Cache-Control': 'no-cache' };
  const res = await fetch(url, {
    headers,
    redirect: 'follow',
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} for ${url}`);
  }
  const chunks = [];
  let total = 0;
  if (!res.body) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) throw new Error(`Response too large (${buf.byteLength} > ${maxBytes})`);
    return buf;
  }
  for await (const chunk of res.body) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += b.byteLength;
    if (total > maxBytes) throw new Error(`Response too large (>${maxBytes} bytes) for ${url}`);
    chunks.push(b);
  }
  return Buffer.concat(chunks);
}

async function fetchGitHubJson(apiPath) {
  const url = apiPath.startsWith('https://') ? apiPath : `https://api.github.com/${apiPath.replace(/^\/+/, '')}`;
  const buf = await fetchBuffer(url, 4 * 1024 * 1024, true);
  return JSON.parse(buf.toString('utf8'));
}

// --- Validation helpers (matching PrismGate packages/plugin-sdk/validation.mjs) ---

function isCodeManifest(m) {
  if (m?.pluginKind === 'middleware' || m?.pluginKind === 'panel') return m.entry === 'index.mjs';
  if (m?.pluginKind && m.pluginKind !== 'provider') return false;
  return (
    typeof m?.entry === 'string' &&
    /^[a-zA-Z0-9_-]+\.m?js$/.test(m.entry) &&
    m.adapter === m.id &&
    (m.accountDriver === undefined || ['web', 'web+api-key', 'api-key', 'device-oauth'].includes(m.accountDriver))
  );
}

function safeFile(name) {
  if (typeof name !== 'string' || !name || name.length > 160) return false;
  if (name.includes('\\') || name.includes('..') || name.startsWith('/') || name.endsWith('/')) return false;
  const parts = name.split('/');
  if (parts.length > 3) return false;
  const file = parts[parts.length - 1];
  if (!/^[a-z0-9][a-z0-9_.-]*\.(?:mjs|json|md|svg|ipynb)$/i.test(file) || RESERVED_SEG.test(file)) return false;
  for (let i = 0; i < parts.length - 1; i++) {
    const seg = parts[i];
    if (!/^[a-z0-9][a-z0-9_-]{0,47}$/i.test(seg) || seg.toLowerCase() === 'node_modules' || RESERVED_SEG.test(seg)) {
      return false;
    }
  }
  return true;
}

function safeSvgDataUrl(raw) {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || Buffer.byteLength(trimmed, 'utf8') > 16384) return undefined;
  if (!/^(?:<\?xml[^>]*\?>\s*)?<svg\b[\s\S]*<\/svg>$/i.test(trimmed)) return undefined;
  if (UNSAFE_SVG_RE.test(trimmed)) return undefined;
  return 'data:image/svg+xml;base64,' + Buffer.from(trimmed, 'utf8').toString('base64');
}

function validatePermissions(raw) {
  if (raw === undefined) return undefined;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Invalid permissions format');
  const allowed = new Set(['network', 'cli', 'browser', 'filesystem']);
  if (Object.keys(raw).some((k) => !allowed.has(k))) throw new Error('Unknown field in permissions');
  const out = {};
  if (raw.network !== undefined) {
    if (
      !Array.isArray(raw.network) ||
      raw.network.length > 16 ||
      !raw.network.every((h) => typeof h === 'string' && h.length <= 128 && HOST_PATTERN.test(h.trim()))
    ) {
      throw new Error('Invalid permissions.network');
    }
    out.network = Array.from(new Set(raw.network.map((h) => h.trim().toLowerCase())));
  }
  if (raw.cli !== undefined) {
    if (
      !Array.isArray(raw.cli) ||
      raw.cli.length > 8 ||
      !raw.cli.every((c) => typeof c === 'string' && CLI_PATTERN.test(c.trim()))
    ) {
      throw new Error('Invalid permissions.cli');
    }
    out.cli = Array.from(new Set(raw.cli.map((c) => c.trim())));
  }
  if (raw.browser !== undefined) {
    if (typeof raw.browser !== 'boolean') throw new Error('Invalid permissions.browser');
    out.browser = raw.browser;
  }
  if (raw.filesystem !== undefined) {
    if (!['none', 'plugin-data', 'host'].includes(raw.filesystem)) {
      throw new Error('Invalid permissions.filesystem');
    }
    out.filesystem = raw.filesystem;
  }
  return Object.keys(out).length ? out : undefined;
}

function isSafePackageName(raw) {
  return typeof raw === 'string' && !raw.includes('..') && PACKAGE_NAME_PATTERN.test(raw);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

const SYSTEM_EVENTS = Object.freeze([
  'account.changed', 'quota.changed', 'task.started', 'task.finished', 'task.failed', 'theme.changed', 'plugin.lifecycle',
]);
const DEPENDENCY_FIELDS = ['provides', 'requires', 'optionalDependencies'];
const ACCOUNT_PROMPT_KEYS = [
  'title',
  'identifierLabel',
  'identifierPlaceholder',
  'syncLabel',
  'labelField',
  'secretField',
  'hideBaseUrl',
  'extraFields',
];
const ACCOUNT_PROMPT_FIELD_KEYS = ['label', 'placeholder'];
const ACCOUNT_PROMPT_EXTRA_TYPES = ['string', 'password', 'number', 'boolean', 'select', 'textarea'];
const ACCOUNT_PROMPT_EXTRA_KEYS = [
  'key',
  'label',
  'type',
  'default',
  'options',
  'min',
  'max',
  'step',
  'placeholder',
  'description',
  'optional',
];
const ACCOUNT_PROMPT_OPTION_KEYS = ['value', 'label', 'description'];
const ACCOUNT_META_KEY = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;
const CREDITS_DISPLAY_KEYS = ['label', 'unit', 'currency'];

function optionalText(value, field, max) {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !value.trim() || value.trim().length > max) {
    throw new Error(`Invalid manifest field ${field}`);
  }
  return value.trim();
}

function validateNames(names, field) {
  if (
    !Array.isArray(names) ||
    names.length > 128 ||
    new Set(names).size !== names.length ||
    names.some((name) => typeof name !== 'string' || !name || name.length > 128 || /[\s\0]/.test(name))
  ) {
    throw new Error(`Invalid plugin ${field}`);
  }
}

/** Same limits as the client SDK: up to 10 keywords of 1-32 characters; spaces are allowed. */
function validateKeywords(keywords) {
  if (
    !Array.isArray(keywords) ||
    keywords.length > 10 ||
    keywords.some((word) => typeof word !== 'string' || !word.trim() || word.trim().length > 32)
  ) {
    throw new Error('Invalid contributes.commands.keywords');
  }
}

function validateContributions(value) {
  if (!isPlainObject(value) || Object.keys(value).some((key) =>
    !['views', 'commands', 'settings', 'events', 'mediaResolvers'].includes(key))) {
    throw new Error('Invalid contributes declaration');
  }
  for (const [key, fields] of [
    ['views', ['icon', 'placement', 'order']],
    ['commands', ['category', 'shortcut', 'description', 'keywords', 'pageKey', 'panelId', 'actionId']],
  ]) {
    const items = value[key];
    if (items === undefined) continue;
    if (!Array.isArray(items)) throw new Error(`contributes.${key} must be an array`);
    validateNames(items.map((item) => item?.id), `contributes.${key}.id`);
    for (const item of items) {
      if (
        !isPlainObject(item) ||
        !/^[a-zA-Z][\w.-]*$/.test(item.id) ||
        !optionalText(item.title, key + '.title', 128) ||
        Object.keys(item).some((k) => !['id', 'title', ...fields].includes(k))
      ) {
        throw new Error(`Invalid contributes.${key} declaration`);
      }
      for (const field of fields) {
        if (field === 'order') {
          if (item.order !== undefined && !Number.isFinite(item.order)) {
            throw new Error('View order must be a finite number');
          }
        } else if (field === 'keywords') {
          if (item.keywords !== undefined) validateKeywords(item.keywords);
        } else {
          optionalText(item[field], key + '.' + field, 512);
        }
      }
    }
  }
  if (value.mediaResolvers !== undefined) validateNames(value.mediaResolvers, 'contributes.mediaResolvers');
  if (value.events !== undefined) {
    validateNames(value.events, 'contributes.events');
    if (value.events.some((name) => !SYSTEM_EVENTS.includes(name))) {
      throw new Error('contributes.events contains unknown system events');
    }
  }
  return value;
}

function validateAccountPromptField(raw, field) {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw) || Object.keys(raw).some((k) => !ACCOUNT_PROMPT_FIELD_KEYS.includes(k))) {
    throw new Error('Invalid accountPrompt.' + field + ' declaration');
  }
  const out = {};
  const label = optionalText(raw.label, 'accountPrompt.' + field + '.label', 64);
  const placeholder = optionalText(raw.placeholder, 'accountPrompt.' + field + '.placeholder', 120);
  if (label) out.label = label;
  if (placeholder) out.placeholder = placeholder;
  return Object.keys(out).length ? out : undefined;
}

function validateAccountPromptExtraFields(raw) {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > 6) throw new Error('Invalid accountPrompt.extraFields declaration');
  const out = raw.map((item) => {
    if (!isPlainObject(item) || Object.keys(item).some((k) => !ACCOUNT_PROMPT_EXTRA_KEYS.includes(k))) {
      throw new Error('Invalid accountPrompt.extraFields entry');
    }
    const key = optionalText(item.key, 'accountPrompt.extraFields.key', 32);
    if (!key || !ACCOUNT_META_KEY.test(key)) throw new Error('Invalid accountPrompt.extraFields.key');
    const label = optionalText(item.label, 'accountPrompt.extraFields.label', 64);
    if (!label) throw new Error('Invalid accountPrompt.extraFields.label');
    const entry = { key, label };
    let fieldType = 'string';
    if (item.type !== undefined) {
      if (!ACCOUNT_PROMPT_EXTRA_TYPES.includes(item.type)) {
        throw new Error('Invalid accountPrompt.extraFields.type');
      }
      fieldType = item.type;
      entry.type = item.type;
    }
    if (fieldType === 'select') {
      if (!Array.isArray(item.options) || !item.options.length || item.options.length > 20) {
        throw new Error('Invalid accountPrompt.extraFields.options');
      }
      const options = item.options.map((opt) => {
        if (!isPlainObject(opt) || Object.keys(opt).some((k) => !ACCOUNT_PROMPT_OPTION_KEYS.includes(k))) {
          throw new Error('Invalid accountPrompt.extraFields.options entry');
        }
        const value = optionalText(opt.value, 'accountPrompt.extraFields.options.value', 64);
        const optLabel = optionalText(opt.label, 'accountPrompt.extraFields.options.label', 64);
        if (!value || !optLabel) throw new Error('Invalid accountPrompt.extraFields.options value/label');
        const normalized = { value, label: optLabel };
        const optDesc = optionalText(opt.description, 'accountPrompt.extraFields.options.description', 160);
        if (optDesc) normalized.description = optDesc;
        return normalized;
      });
      if (new Set(options.map((opt) => opt.value)).size !== options.length) {
        throw new Error('Duplicate accountPrompt.extraFields.options.value');
      }
      entry.options = options;
    } else if (item.options !== undefined) {
      throw new Error('accountPrompt.extraFields.options is only allowed for select');
    }
    for (const numKey of ['min', 'max', 'step']) {
      if (item[numKey] !== undefined) {
        if (fieldType !== 'number' || typeof item[numKey] !== 'number' || !Number.isFinite(item[numKey])) {
          throw new Error('Invalid accountPrompt.extraFields.' + numKey);
        }
        entry[numKey] = item[numKey];
      }
    }
    if (entry.min !== undefined && entry.max !== undefined && entry.min > entry.max) {
      throw new Error('Invalid accountPrompt.extraFields min/max');
    }
    if (entry.step !== undefined && entry.step <= 0) {
      throw new Error('Invalid accountPrompt.extraFields.step');
    }
    if (item.default !== undefined) {
      const def = optionalText(item.default, 'accountPrompt.extraFields.default', 128);
      if (!def) throw new Error('Invalid accountPrompt.extraFields.default');
      if (fieldType === 'select' && !entry.options.some((opt) => opt.value === def)) {
        throw new Error('accountPrompt.extraFields.default must match options');
      }
      if (fieldType === 'boolean' && def !== 'true' && def !== 'false') {
        throw new Error('Invalid boolean accountPrompt.extraFields.default');
      }
      if (fieldType === 'number') {
        const parsed = Number(def);
        if (
          !Number.isFinite(parsed) ||
          (entry.min !== undefined && parsed < entry.min) ||
          (entry.max !== undefined && parsed > entry.max)
        ) {
          throw new Error('Invalid number accountPrompt.extraFields.default');
        }
      }
      entry.default = def;
    }
    const placeholder = optionalText(item.placeholder, 'accountPrompt.extraFields.placeholder', 120);
    if (placeholder) entry.placeholder = placeholder;
    const description = optionalText(item.description, 'accountPrompt.extraFields.description', 200);
    if (description) entry.description = description;
    if (item.optional !== undefined) {
      if (typeof item.optional !== 'boolean') throw new Error('Invalid accountPrompt.extraFields.optional');
      entry.optional = item.optional;
    }
    return entry;
  });
  if (new Set(out.map((item) => item.key)).size !== out.length) {
    throw new Error('Duplicate accountPrompt.extraFields.key');
  }
  return out;
}

function validateAccountPrompt(raw) {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw) || Object.keys(raw).some((k) => !ACCOUNT_PROMPT_KEYS.includes(k))) {
    throw new Error('Invalid accountPrompt declaration');
  }
  const out = {};
  for (const key of ['title', 'identifierLabel', 'identifierPlaceholder', 'syncLabel']) {
    const value = optionalText(raw[key], 'accountPrompt.' + key, key === 'identifierPlaceholder' ? 120 : 64);
    if (value) out[key] = value;
  }
  const labelField = validateAccountPromptField(raw.labelField, 'labelField');
  if (labelField) out.labelField = labelField;
  const secretField = validateAccountPromptField(raw.secretField, 'secretField');
  if (secretField) out.secretField = secretField;
  if (raw.hideBaseUrl !== undefined) {
    if (typeof raw.hideBaseUrl !== 'boolean') throw new Error('Invalid accountPrompt.hideBaseUrl');
    out.hideBaseUrl = raw.hideBaseUrl;
  }
  const extraFields = validateAccountPromptExtraFields(raw.extraFields);
  if (extraFields) out.extraFields = extraFields;
  return Object.keys(out).length ? out : undefined;
}

function validateCreditsDisplay(raw) {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw) || Object.keys(raw).some((k) => !CREDITS_DISPLAY_KEYS.includes(k))) {
    throw new Error('Invalid creditsDisplay declaration');
  }
  const out = {};
  for (const key of CREDITS_DISPLAY_KEYS) {
    const value = optionalText(raw[key], 'creditsDisplay.' + key, 24);
    if (value) out[key] = value;
  }
  return Object.keys(out).length ? out : undefined;
}

function validateIdentityMissingHint(raw) {
  return optionalText(raw, 'identityMissingHint', 200);
}

function validatePanelIcon(raw) {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || !/^[a-z0-9./_-]{1,64}$/i.test(raw.trim())) {
    throw new Error('Invalid panelIcon');
  }
  return raw.trim();
}

function validateMinHostVersion(value) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string' || !HOST_VERSION_RE.test(value.trim())) {
    throw new Error('Invalid minHostVersion');
  }
  return value.trim();
}

function normalizeCapabilities(raw) {
  if (!Array.isArray(raw)) return [];
  const capabilities = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !ALLOWED_CAPABILITIES.includes(item)) {
      throw new Error(`Unsupported capability: ${String(item)}`);
    }
    if (!capabilities.includes(item)) capabilities.push(item);
  }
  return capabilities;
}

/** Copy SDK-declared catalog fields so they are neither dropped nor silently ignored. */
function extractCatalogManifestFields(manifest) {
  const out = {};
  for (const field of DEPENDENCY_FIELDS) {
    if (manifest[field] === undefined) continue;
    validateNames(manifest[field], field);
    out[field] = manifest[field];
  }
  if (manifest.contributes !== undefined) {
    out.contributes = validateContributions(manifest.contributes);
  }
  if (manifest.mediaHosts !== undefined) {
    out.mediaHosts = validatePermissions({ network: manifest.mediaHosts }).network;
  }
  const accountPrompt = validateAccountPrompt(manifest.accountPrompt);
  const identityMissingHint = validateIdentityMissingHint(manifest.identityMissingHint);
  const creditsDisplay = validateCreditsDisplay(manifest.creditsDisplay);
  const panelIcon = validatePanelIcon(manifest.panelIcon);
  const minHostVersion = validateMinHostVersion(manifest.minHostVersion);
  if (accountPrompt) out.accountPrompt = accountPrompt;
  if (identityMissingHint) out.identityMissingHint = identityMissingHint;
  if (creditsDisplay) out.creditsDisplay = creditsDisplay;
  if (panelIcon) out.panelIcon = panelIcon;
  if (minHostVersion) out.minHostVersion = minHostVersion;
  return out;
}

/** Host / SDK use pluginKind; older manifests may still declare pluginType. */
function resolvePluginKind(manifest) {
  const fromKind = typeof manifest?.pluginKind === 'string' ? manifest.pluginKind.trim() : '';
  const fromType = typeof manifest?.pluginType === 'string' ? manifest.pluginType.trim() : '';
  const raw = fromKind || fromType || 'provider';
  return ALLOWED_PLUGIN_KINDS.has(raw) ? raw : 'provider';
}

function validatePrerequisites(raw) {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > 8) throw new Error('Invalid prerequisites format');
  const allowed = new Set([
    'kind',
    'name',
    'label',
    'hint',
    'command',
    'optional',
    'versionArgs',
    'install',
    'registry',
    'postInstallHint',
  ]);
  const out = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error('Invalid prerequisite entry');
    if (Object.keys(item).some((k) => !allowed.has(k))) throw new Error('Unknown prerequisite field');
    const kind = item.kind;
    if (kind !== 'cli' && kind !== 'env') throw new Error('Prerequisite kind must be cli or env');
    const name = typeof item.name === 'string' ? item.name.trim() : '';
    if (kind === 'cli' ? !CLI_PATTERN.test(name) : !ENV_PATTERN.test(name)) {
      throw new Error(`Invalid prerequisite name: ${name}`);
    }
    const entry = { kind, name };
    for (const key of ['label', 'hint', 'command']) {
      if (item[key] !== undefined) {
        if (typeof item[key] !== 'string' || !item[key].trim() || item[key].length > 200) {
          throw new Error(`Invalid prerequisite ${key}`);
        }
        entry[key] = item[key].trim();
      }
    }
    if (item.optional !== undefined) {
      if (typeof item.optional !== 'boolean') throw new Error('Invalid prerequisite optional');
      entry.optional = item.optional;
    }
    if (kind !== 'cli') {
      out.push(entry);
      continue;
    }
    if (item.versionArgs !== undefined) {
      if (
        !Array.isArray(item.versionArgs) ||
        item.versionArgs.length > 4 ||
        !item.versionArgs.every((arg) => typeof arg === 'string' && VERSION_ARG_PATTERN.test(arg))
      ) {
        throw new Error('Invalid prerequisite versionArgs');
      }
      entry.versionArgs = [...item.versionArgs];
    }
    if (item.install !== undefined) {
      if (!item.install || typeof item.install !== 'object' || Array.isArray(item.install)) {
        throw new Error('Invalid prerequisite install');
      }
      const { manager, package: pkg } = item.install;
      if (!INSTALL_MANAGERS.has(manager) || !isSafePackageName(pkg)) {
        throw new Error('Invalid prerequisite install spec');
      }
      entry.install = { manager, package: pkg };
    }
    if (item.registry !== undefined) {
      if (!item.registry || typeof item.registry !== 'object' || Array.isArray(item.registry)) {
        throw new Error('Invalid prerequisite registry');
      }
      const { type, package: pkg } = item.registry;
      if (!REGISTRY_TYPES.has(type) || !isSafePackageName(pkg)) {
        throw new Error('Invalid prerequisite registry spec');
      }
      entry.registry = { type, package: pkg };
    }
    if (item.postInstallHint !== undefined) {
      if (typeof item.postInstallHint !== 'string' || !item.postInstallHint.trim() || item.postInstallHint.length > 240) {
        throw new Error('Invalid prerequisite postInstallHint');
      }
      entry.postInstallHint = item.postInstallHint.trim();
    }
    out.push(entry);
  }
  return out.length ? out : undefined;
}

function collectBundleFileNames(pkg, manifest) {
  const names = [];
  if (Array.isArray(pkg.files) && pkg.files.length > 0) {
    if (pkg.files.length > 40 || !pkg.files.every(safeFile)) {
      throw new Error('Invalid package.json files list');
    }
    names.push(...pkg.files);
  } else {
    names.push('prism-plugin.json', 'README.md');
    if (typeof manifest.entry === 'string' && safeFile(manifest.entry)) {
      names.push(manifest.entry);
    }
  }
  if (typeof manifest.entry === 'string' && safeFile(manifest.entry) && !names.includes(manifest.entry)) {
    names.push(manifest.entry);
  }
  if (!names.includes('package.json')) names.push('package.json');
  if (!names.includes('prism-plugin.json')) names.push('prism-plugin.json');
  if (new Set(names.map((n) => n.toLowerCase())).size !== names.length) {
    throw new Error('Duplicate file names in bundle');
  }
  return names.sort();
}

/**
 * Exact byte-for-byte compatible SHA-256 bundle digest with
 * PrismGate packages/plugin-sdk/validation.mjs -> bundleDigest(names, files).
 */
function bundleDigest(names, files) {
  const hash = crypto.createHash('sha256');
  let total = 0;
  for (const name of [...names].sort()) {
    const data = files[name];
    if (
      !safeFile(name) ||
      typeof data !== 'string' ||
      /[\0\uFFFD]/.test(data) ||
      Buffer.from(data).toString() !== data
    ) {
      throw new Error(`Invalid or missing bundle file: ${name}`);
    }
    const size = Buffer.byteLength(data);
    if (size > 262144 || (total += size) > 2097152) {
      throw new Error(`Bundle size limit exceeded at ${name}`);
    }
    hash.update(name).update('\0').update(data).update('\0');
  }
  return hash.digest('hex');
}

function truncateUtf8(text, maxBytes = 16384) {
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  let low = 0;
  let high = text.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (Buffer.byteLength(text.slice(0, mid), 'utf8') <= maxBytes) low = mid;
    else high = mid - 1;
  }
  return text.slice(0, low).trimEnd();
}

function extractRecentChangelog(markdown, maxVersions = 2, maxBytes = 16384) {
  if (typeof markdown !== 'string' || !markdown.trim()) return undefined;
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const sections = [];
  let current = null;
  for (const line of lines) {
    if (/^##\s+/.test(line)) {
      if (current && current.length) sections.push(current.join('\n').trim());
      current = [line];
    } else if (current) {
      current.push(line);
    }
  }
  if (current && current.length) sections.push(current.join('\n').trim());
  const selected = (sections.length ? sections.slice(0, maxVersions).join('\n\n') : markdown.trim()).trim();
  if (!selected) return undefined;
  return truncateUtf8(selected, maxBytes);
}

// --- SAST Static Security Scanner ---

/**
 * Strips JS single-line (//) and block (/* *\/) comments while keeping string/template
 * literals intact so doc-comment URLs or comments do not trigger false positives.
 */
function stripJsComments(source) {
  let out = '';
  let i = 0;
  const n = source.length;
  let mode = 'code'; // 'code' | 'single' | 'double' | 'template' | 'line-comment' | 'block-comment'
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : '';
    if (mode === 'code') {
      if (ch === '/' && next === '/') {
        mode = 'line-comment';
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === '/' && next === '*') {
        mode = 'block-comment';
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === "'") mode = 'single';
      else if (ch === '"') mode = 'double';
      else if (ch === '`') mode = 'template';
      out += ch;
      i += 1;
    } else if (mode === 'line-comment') {
      if (ch === '\n') {
        mode = 'code';
        out += '\n';
      } else {
        out += ' ';
      }
      i += 1;
    } else if (mode === 'block-comment') {
      if (ch === '*' && next === '/') {
        mode = 'code';
        out += '  ';
        i += 2;
      } else {
        out += ch === '\n' ? '\n' : ' ';
        i += 1;
      }
    } else if (mode === 'single' || mode === 'double' || mode === 'template') {
      out += ch;
      if (ch === '\\' && i + 1 < n) {
        out += source[i + 1];
        i += 2;
        continue;
      }
      if ((mode === 'single' && ch === "'") || (mode === 'double' && ch === '"') || (mode === 'template' && ch === '`')) {
        mode = 'code';
      }
      i += 1;
    }
  }
  return out;
}

function hostMatchesWhitelist(hostname, allowList) {
  if (!Array.isArray(allowList) || !allowList.length) return false;
  const host = hostname.toLowerCase();
  for (const patternRaw of allowList) {
    const pattern = String(patternRaw || '').trim().toLowerCase();
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      if (host === suffix || host.endsWith('.' + suffix)) return true;
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

function hasModuleImport(code, moduleNames) {
  const escaped = moduleNames.map((m) => m.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  const re = new RegExp(
    `(?:(?:import|export)\\s+[^;]*?\\bfrom\\s*|import\\s*\\(\\s*|\\brequire\\s*\\(\\s*)['"\`](?:${escaped})['"\`]`,
    'g',
  );
  return re.test(code);
}

/** Abort before signing so a broken official plugin never vanishes from the live index; the last good one stays published. */
function assertOfficialComplete(failures) {
  if (failures.length) {
    throw new Error(`Official plugins failed, keeping the published index: ${failures.join('; ')}`);
  }
}

export {
  ALLOWED_CAPABILITIES,
  assertOfficialComplete,
  bundleDigest,
  extractCatalogManifestFields,
  isCodeManifest,
  normalizeCapabilities,
  safeFile,
};

export function scanSecurity(files, manifest) {
  const findings = [];
  const permissions = manifest?.permissions || {};
  const hasCliPerm = Array.isArray(permissions.cli) && permissions.cli.length > 0;
  const fsDenied = permissions.filesystem === 'none';
  const networkWhitelist = Array.isArray(permissions.network) ? permissions.network : [];

  for (const [file, rawContent] of Object.entries(files)) {
    if (!/\.(?:mjs|js|cjs)$/i.test(file) || typeof rawContent !== 'string') continue;
    const code = stripJsComments(rawContent);

    // --- High severity (block) ---
    if (/(?:^|[^\w$.])eval\s*\(|(?:globalThis|window|global)\s*(?:\.\s*eval\s*\(|\[\s*['"`]eval['"`]\s*\])/.test(code)) {
      findings.push({
        severity: 'high',
        code: 'NO_EVAL',
        file,
        message: 'Detected dynamic code execution via eval()',
      });
    }

    if (/\bnew\s+Function\b/.test(code)) {
      findings.push({
        severity: 'high',
        code: 'NO_NEW_FUNCTION',
        file,
        message: 'Detected dynamic code construction via new Function()',
      });
    }

    if (hasModuleImport(code, ['node:vm', 'vm'])) {
      findings.push({
        severity: 'high',
        code: 'NO_VM_MODULE',
        file,
        message: 'Importing node:vm / vm module is prohibited',
      });
    }

    if (hasModuleImport(code, ['node:worker_threads', 'worker_threads'])) {
      findings.push({
        severity: 'high',
        code: 'NO_WORKER_THREADS',
        file,
        message: 'Importing node:worker_threads / worker_threads is prohibited',
      });
    }

    if (!hasCliPerm && hasModuleImport(code, ['node:child_process', 'child_process'])) {
      findings.push({
        severity: 'high',
        code: 'UNDECLARED_CHILD_PROCESS',
        file,
        message: 'Importing child_process without declaring permissions.cli',
      });
    }

    // --- Medium severity (warn) ---
    if (fsDenied && hasModuleImport(code, ['node:fs', 'fs', 'node:fs/promises', 'fs/promises'])) {
      findings.push({
        severity: 'medium',
        code: 'UNDECLARED_FS',
        file,
        message: 'Importing node:fs while permissions.filesystem is set to "none"',
      });
    }

    const sensitiveEnvMatches = new Set();
    const envRe =
      /\bprocess\.env\s*(?:\.\s*(GITHUB_TOKEN|OPENAI_API_KEY|AWS_[A-Z0-9_]+)\b|\[\s*['"`](GITHUB_TOKEN|OPENAI_API_KEY|AWS_[A-Z0-9_]+)['"`]\s*\])/g;
    let envMatch;
    while ((envMatch = envRe.exec(code)) !== null) {
      sensitiveEnvMatches.add(envMatch[1] || envMatch[2]);
    }
    for (const envName of sensitiveEnvMatches) {
      findings.push({
        severity: 'medium',
        code: 'SENSITIVE_ENV_ACCESS',
        file,
        message: `Direct read of sensitive environment variable ${envName}`,
      });
    }

    // Hardcoded external HTTPS domains outside permissions.network whitelist
    const undeclaredHosts = new Set();
    const urlRe = /https:\/\/[a-zA-Z0-9.-]+(?::\d+)?(?:\/[^\s'"`<>)]*)?/g;
    let urlMatch;
    while ((urlMatch = urlRe.exec(code)) !== null) {
      let parsed;
      try {
        parsed = new URL(urlMatch[0]);
      } catch {
        continue;
      }
      const host = parsed.hostname.toLowerCase();
      if (!host || !host.includes('.') || host.endsWith('.local') || IGNORED_DOC_HOSTS.has(host)) {
        continue;
      }
      if (!hostMatchesWhitelist(host, networkWhitelist)) {
        undeclaredHosts.add(host);
      }
    }
    for (const host of Array.from(undeclaredHosts).sort()) {
      findings.push({
        severity: 'medium',
        code: 'UNDECLARED_NETWORK_HOST',
        file,
        message: `Hardcoded HTTPS host "${host}" is not declared in permissions.network`,
      });
    }

    // Suspicious long Base64 obfuscated strings (> 2000 chars in atob / Buffer.from(..., 'base64'))
    const longBase64Re =
      /(?:\batob\s*\(\s*['"`]([A-Za-z0-9+/=_-]{2001,})['"`]|\bBuffer\.from\s*\(\s*['"`]([A-Za-z0-9+/=_-]{2001,})['"`]\s*,\s*['"`]base64(?:url)?['"`]\s*\))/;
    if (longBase64Re.test(code)) {
      findings.push({
        severity: 'medium',
        code: 'SUSPICIOUS_BASE64_PAYLOAD',
        file,
        message: 'Detected long (>2000 chars) Base64-encoded payload passed to atob() or Buffer.from(..., "base64")',
      });
    }
  }

  let level = 'pass';
  if (findings.some((f) => f.severity === 'high')) level = 'block';
  else if (findings.some((f) => f.severity === 'medium')) level = 'warn';

  return { level, findings };
}

// --- Repository processing ---

async function inspectRepository(repo, tier) {
  const fullName = String(repo.full_name || '').trim();
  if (!SAFE_REPO_FULLNAME_RE.test(fullName)) {
    throw new Error(`Unsafe repo name: ${fullName}`);
  }
  const defaultBranch = String(repo.default_branch || 'main').trim();
  const commitMeta = await fetchGitHubJson(
    `repos/${fullName}/commits/${encodeURIComponent(defaultBranch)}`,
  );
  const commit = String(commitMeta?.sha || '').trim();
  if (!SHA40_RE.test(commit)) {
    throw new Error(`Invalid commit SHA for ${fullName}`);
  }

  const rawBase = `https://raw.githubusercontent.com/${fullName}/${commit}/`;
  const [pkgBuf, manifestBuf, iconBuf, changelogBuf] = await Promise.all([
    fetchBuffer(rawBase + 'package.json', 262144),
    fetchBuffer(rawBase + 'prism-plugin.json', 262144),
    fetchBuffer(rawBase + 'icon.svg', 16384).catch(() => null),
    fetchBuffer(rawBase + 'CHANGELOG.md', 65536).catch(() => null),
  ]);

  const pkgText = pkgBuf.toString('utf8');
  const manifestText = manifestBuf.toString('utf8');
  const pkg = JSON.parse(pkgText);
  const manifest = JSON.parse(manifestText);

  const id = typeof manifest.id === 'string' ? manifest.id.trim() : '';
  if (!PLUGIN_ID_RE.test(id) || RESERVED_IDS_RE.test(id)) {
    throw new Error(`Invalid plugin id "${id}" in ${fullName}`);
  }
  if (tier === 'official') {
    const match = OFFICIAL_REPO_RE.exec(fullName);
    if (!match) {
      throw new Error(`Official repo ${fullName} does not match prismgate-dev/prismgate-plugin-*`);
    }
  }

  const version = typeof manifest.version === 'string' ? manifest.version.trim() : '';
  if (!SEMVER_RE.test(version) || pkg.version !== version) {
    throw new Error(`Version mismatch in ${fullName}: manifest=${version} pkg=${pkg.version}`);
  }
  if (manifest.protocolVersion !== 1) {
    throw new Error(`Unsupported protocolVersion in ${fullName}: ${manifest.protocolVersion}`);
  }
  if (!['./prism-plugin.json', 'prism-plugin.json'].includes(pkg.prismGate?.manifest)) {
    throw new Error(`Invalid pkg.prismGate.manifest in ${fullName}`);
  }

  const pluginKind = resolvePluginKind(manifest);
  const pluginType = pluginKind;

  const capabilities = manifest.capabilities === undefined ? [] : normalizeCapabilities(manifest.capabilities);
  if (pluginKind === 'provider' && capabilities.length === 0) {
    throw new Error(`Provider plugin ${fullName} has no valid capabilities`);
  }

  const catalogFields = extractCatalogManifestFields(manifest);
  const minHostVersion =
    catalogFields.minHostVersion ||
    (typeof pkg.prismGate?.minHostVersion === 'string' ? validateMinHostVersion(pkg.prismGate.minHostVersion) : undefined);

  const permissions = validatePermissions(manifest.permissions);
  const prerequisites = validatePrerequisites(manifest.prerequisites);

  const fileNames = collectBundleFileNames(pkg, manifest);
  for (const name of fileNames) {
    if (/\.ipynb$/i.test(name) && (tier !== 'official' || !/^notebooks\/[^/]+\.ipynb$/i.test(name))) {
      throw new Error('Notebooks must be in the notebooks directory of an official plugin');
    }
  }
  const files = {
    'package.json': pkgText,
    'prism-plugin.json': manifestText,
  };
  if (iconBuf && fileNames.includes('icon.svg')) {
    files['icon.svg'] = iconBuf.toString('utf8');
  }
  if (changelogBuf && fileNames.includes('CHANGELOG.md')) {
    files['CHANGELOG.md'] = changelogBuf.toString('utf8');
  }

  const remaining = fileNames.filter((name) => files[name] === undefined);
  await Promise.all(
    remaining.map(async (name) => {
      const buf = await fetchBuffer(rawBase + name, 262144);
      files[name] = buf.toString('utf8');
    }),
  );

  const bundleSha256 = bundleDigest(fileNames, files);
  const security = scanSecurity(files, { ...manifest, ...(permissions ? { permissions } : {}) });

  const icon = safeSvgDataUrl(iconBuf?.toString('utf8'));
  const recentChangelog = extractRecentChangelog(changelogBuf?.toString('utf8'), 2, 16384);
  const avatarUrl =
    typeof repo.owner?.avatar_url === 'string' &&
    repo.owner.avatar_url.startsWith('https://avatars.githubusercontent.com/')
      ? repo.owner.avatar_url
      : undefined;

  const summary =
    (typeof manifest.summary === 'string' && manifest.summary.trim()) ||
    (typeof pkg.description === 'string' && pkg.description.trim()) ||
    (typeof repo.description === 'string' && repo.description.trim()) ||
    manifest.name ||
    id;

  const entry = {
    id,
    name: typeof manifest.name === 'string' && manifest.name.trim() ? manifest.name.trim().slice(0, 48) : id,
    version,
    packageName: typeof pkg.name === 'string' ? pkg.name : fullName,
    pluginType,
    pluginKind,
    tier,
    kind: 'git',
    spec: `https://github.com/${fullName}#${commit}`,
    repository: `https://github.com/${fullName}`,
    fullName,
    defaultBranch,
    commit,
    bundleSha256,
    files: fileNames,
    ...(isCodeManifest(manifest) ? { codePlugin: true } : {}),
    ...(typeof manifest.family === 'string' && manifest.family.trim()
      ? { family: manifest.family.trim().slice(0, 64) }
      : {}),
    summary: String(summary).slice(0, 400),
    ...(capabilities.length ? { capabilities } : {}),
    ...(pluginKind === 'theme' && isPlainObject(manifest.theme) ? { theme: manifest.theme } : {}),
    ...(pluginKind === 'panel' && isPlainObject(manifest.panel) ? { panel: manifest.panel } : {}),
    ...(pluginKind === 'middleware' && isPlainObject(manifest.middleware)
      ? { middleware: manifest.middleware }
      : {}),
    ...(typeof manifest.accountDriver === 'string' ? { accountDriver: manifest.accountDriver } : {}),
    ...(typeof pkg.license === 'string' && pkg.license.trim() ? { license: pkg.license.trim().slice(0, 64) } : {}),
    ...(typeof manifest.riskNote === 'string' && manifest.riskNote.trim()
      ? { riskNote: manifest.riskNote.trim().slice(0, 48) }
      : {}),
    ...(minHostVersion ? { minHostVersion } : {}),
    ...(catalogFields.contributes ? { contributes: catalogFields.contributes } : {}),
    ...(catalogFields.provides ? { provides: catalogFields.provides } : {}),
    ...(catalogFields.requires ? { requires: catalogFields.requires } : {}),
    ...(catalogFields.optionalDependencies ? { optionalDependencies: catalogFields.optionalDependencies } : {}),
    ...(catalogFields.mediaHosts ? { mediaHosts: catalogFields.mediaHosts } : {}),
    ...(catalogFields.accountPrompt ? { accountPrompt: catalogFields.accountPrompt } : {}),
    ...(catalogFields.creditsDisplay ? { creditsDisplay: catalogFields.creditsDisplay } : {}),
    ...(catalogFields.identityMissingHint ? { identityMissingHint: catalogFields.identityMissingHint } : {}),
    ...(catalogFields.panelIcon ? { panelIcon: catalogFields.panelIcon } : {}),
    ...(permissions ? { permissions } : {}),
    ...(prerequisites ? { prerequisites } : {}),
    author: String(repo.owner?.login || pkg.author || '').trim(),
    ...(avatarUrl ? { avatarUrl } : {}),
    ...(icon ? { icon } : {}),
    ...(recentChangelog ? { recentChangelog } : {}),
    stars: Number(repo.stargazers_count || 0),
    updatedAt: String(repo.pushed_at || repo.updated_at || ''),
    security,
  };

  return entry;
}

// --- HTML dashboard generator ---

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderIndexHtml(registry, sigObj, pubKeyFingerprint) {
  const badge = (level) => {
    const map = {
      pass: ['#10b981', 'PASS'],
      warn: ['#f59e0b', 'WARN'],
      block: ['#ef4444', 'BLOCK'],
    };
    const [color, label] = map[level] || ['#64748b', String(level || 'N/A').toUpperCase()];
    return `<span class="badge" style="border-color:${color};color:${color}">${label}</span>`;
  };

  const renderRows = (list) =>
    list
      .map(
        (p) => `<tr>
          <td><div class="plugin-cell">${
            p.icon ? `<img class="icon" src="${escapeHtml(p.icon)}" alt="" width="24" height="24">` : ''
          }<div><strong>${escapeHtml(p.name)}</strong><div class="muted">${escapeHtml(p.id)} · ${escapeHtml(p.pluginKind || p.pluginType)}</div></div></div></td>
          <td><code>v${escapeHtml(p.version)}</code></td>
          <td>${(p.capabilities || []).map((c) => `<span class="cap">${escapeHtml(c)}</span>`).join(' ')}</td>
          <td>${badge(p.security?.level)}${
            p.security?.findings?.length ? ` <span class="muted">(${p.security.findings.length})</span>` : ''
          }</td>
          <td><a href="${escapeHtml(p.repository)}" target="_blank" rel="noopener">${escapeHtml(p.fullName)}</a></td>
        </tr>`,
      )
      .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>PrismGate Plugin Registry</title>
  <link rel="icon" type="image/svg+xml" href="./logo.svg" />
  <style>
    :root {
      color-scheme: dark;
      --bg: #09090b;
      --card: #111114;
      --surface: #17171c;
      --border: #27272a;
      --border-strong: rgba(228, 228, 231, 0.22);
      --text: #f4f4f5;
      --muted: #a1a1aa;
      --accent: #f05110;
      --accent-soft: #ff7a3d;
      --accent-glow: rgba(240, 81, 16, 0.14);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background:
        radial-gradient(ellipse 65% 32% at 50% -8%, var(--accent-glow), transparent 70%),
        var(--bg);
      color: var(--text);
      line-height: 1.5;
      min-height: 100vh;
    }
    main { max-width: 1040px; margin: 0 auto; padding: 40px 20px 64px; }
    .brand-header { display: flex; align-items: center; gap: 16px; margin-bottom: 8px; }
    .brand-logo {
      width: 44px;
      height: 44px;
      border-radius: 10px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      padding: 4px;
      flex-shrink: 0;
      box-shadow: 0 0 24px rgba(240, 81, 16, 0.18);
    }
    h1 { margin: 0 0 4px; font-size: 28px; letter-spacing: -0.02em; color: var(--text); }
    h2 { margin: 32px 0 12px; font-size: 18px; color: var(--text); letter-spacing: -0.01em; }
    .muted { color: var(--muted); font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 24px 0; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      transition: border-color 0.15s ease;
    }
    .card:hover { border-color: var(--border-strong); }
    .metric { font-size: 28px; font-weight: 700; margin-top: 4px; color: var(--text); }
    .links { display: flex; flex-wrap: wrap; gap: 10px; margin: 16px 0; }
    .btn {
      display: inline-block;
      padding: 8px 14px;
      border-radius: 8px;
      background: var(--card);
      border: 1px solid var(--border);
      color: var(--accent-soft);
      text-decoration: none;
      font-size: 13px;
      font-weight: 500;
      transition: border-color 0.15s ease, background 0.15s ease, color 0.15s ease;
    }
    .btn:hover {
      border-color: var(--accent);
      background: rgba(240, 81, 16, 0.1);
      color: var(--text);
      text-decoration: none;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
    }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); font-size: 14px; }
    th {
      color: var(--muted);
      background: var(--surface);
      font-weight: 600;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    tr:last-child td { border-bottom: none; }
    tbody tr:hover { background: rgba(255, 255, 255, 0.02); }
    a { color: var(--accent-soft); text-decoration: none; }
    a:hover { color: var(--accent); text-decoration: underline; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #e4e4e7;
    }
    .plugin-cell { display: flex; align-items: center; gap: 10px; }
    .icon {
      border-radius: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 2px;
      flex-shrink: 0;
    }
    .badge { display: inline-block; padding: 2px 8px; border: 1px solid; border-radius: 999px; font-size: 11px; font-weight: 600; }
    .cap {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: #d4d4d8;
      font-size: 11px;
      margin-right: 4px;
    }
    .meta-box {
      background: var(--card);
      border: 1px solid var(--border);
      border-left: 3px solid var(--accent);
      border-radius: 12px;
      padding: 14px 16px;
      font-size: 13px;
      margin-top: 16px;
    }
    .meta-box div { margin: 4px 0; word-break: break-all; }
  </style>
</head>
<body>
  <main>
    <div class="brand-header">
      <img class="brand-logo" src="./logo.svg" alt="PrismGate" width="44" height="44" />
      <div>
        <h1>PrismGate Plugin Registry</h1>
        <div class="muted">Automated signed plugin index &amp; static security scanner (Schema v${escapeHtml(registry.schemaVersion)})</div>
      </div>
    </div>

    <div class="grid">
      <div class="card"><div class="muted">Official Plugins</div><div class="metric">${escapeHtml(registry.stats.officialCount)}</div></div>
      <div class="card"><div class="muted">Community Plugins</div><div class="metric">${escapeHtml(registry.stats.communityCount)}</div></div>
      <div class="card"><div class="muted">Blocked (SAST)</div><div class="metric">${escapeHtml(registry.stats.blockedCount)}</div></div>
      <div class="card"><div class="muted">Signed</div><div class="metric">${sigObj ? 'Ed25519' : 'Unsigned'}</div></div>
    </div>

    <div class="links">
      <a class="btn" href="./registry.json">registry.json</a>
      <a class="btn" href="./registry.sig">registry.sig</a>
      <a class="btn" href="./public-key.pem">public-key.pem</a>
      <a class="btn" href="https://cdn.jsdelivr.net/gh/prismgate-dev/plugin-registry@gh-pages/registry.json" target="_blank" rel="noopener">jsDelivr Mirror</a>
    </div>

    <div class="meta-box">
      <div><strong>Generated At:</strong> <code>${escapeHtml(registry.generatedAt)}</code></div>
      <div><strong>Key ID:</strong> <code>${escapeHtml(registry.keyId)}</code></div>
      ${pubKeyFingerprint ? `<div><strong>Public Key SHA-256:</strong> <code>${escapeHtml(pubKeyFingerprint)}</code></div>` : ''}
      ${sigObj ? `<div><strong>Registry SHA-256:</strong> <code>${escapeHtml(sigObj.sha256)}</code></div>` : ''}
    </div>

    <h2>Official Plugins (${registry.official.length})</h2>
    <table>
      <thead><tr><th>Plugin</th><th>Version</th><th>Capabilities</th><th>SAST</th><th>Repository</th></tr></thead>
      <tbody>${renderRows(registry.official)}</tbody>
    </table>

    <h2>Community Plugins (${registry.community.length})</h2>
    <table>
      <thead><tr><th>Plugin</th><th>Version</th><th>Capabilities</th><th>SAST</th><th>Repository</th></tr></thead>
      <tbody>${
        registry.community.length
          ? renderRows(registry.community)
          : '<tr><td colspan="5" class="muted">No community plugins indexed yet.</td></tr>'
      }</tbody>
    </table>
  </main>
</body>
</html>
`;
}

// --- Main entry ---

async function main() {
  console.log('[build-registry] Discovering official & community repositories...');
  const [officialSearch, communitySearch] = await Promise.all([
    fetchGitHubJson(
      `search/repositories?q=org:${OFFICIAL_ORG}+topic:prismgate-official-plugin+archived:false&per_page=50`,
    ),
    fetchGitHubJson('search/repositories?q=topic:prismgate-plugin+archived:false&per_page=50'),
  ]);

  const officialCandidates = (Array.isArray(officialSearch?.items) ? officialSearch.items : []).filter((r) =>
    OFFICIAL_REPO_RE.test(String(r?.full_name || '').trim()),
  );

  const officialEntries = [];
  const officialFailures = [];
  const officialIds = new Set();

  for (const repo of officialCandidates) {
    try {
      const entry = await inspectRepository(repo, 'official');
      officialEntries.push(entry);
      officialIds.add(entry.id);
      console.log(
        `[official] ${entry.id}@${entry.version} (${entry.commit.slice(0, 7)}) sast=${entry.security.level} findings=${entry.security.findings.length}`,
      );
    } catch (err) {
      console.error(`[official] FAIL ${repo.full_name}: ${err.message}`);
      officialFailures.push(`${repo.full_name}: ${err.message}`);
    }
  }
  assertOfficialComplete(officialFailures);
  officialEntries.sort((a, b) => a.id.localeCompare(b.id));

  const communityCandidates = (Array.isArray(communitySearch?.items) ? communitySearch.items : []).filter((r) => {
    const owner = String(r?.owner?.login || '').toLowerCase();
    const topics = Array.isArray(r?.topics) ? r.topics.map((t) => String(t).toLowerCase()) : [];
    const fullName = String(r?.full_name || '').trim();
    if (owner === OFFICIAL_ORG) return false;
    if (topics.includes('prismgate-official-plugin')) return false;
    if (OFFICIAL_REPO_RE.test(fullName)) return false;
    return true;
  });

  const communityEntries = [];
  const blockedEntries = [];
  const seenCommunityIds = new Set();

  for (const repo of communityCandidates) {
    try {
      const entry = await inspectRepository(repo, 'community');
      if (officialIds.has(entry.id)) {
        console.warn(`[community] SKIP ${repo.full_name}: collides with official plugin id "${entry.id}"`);
        continue;
      }
      if (seenCommunityIds.has(entry.id)) {
        console.warn(`[community] SKIP ${repo.full_name}: duplicate community plugin id "${entry.id}"`);
        continue;
      }
      if (entry.security.level === 'block') {
        blockedEntries.push({
          id: entry.id,
          fullName: entry.fullName,
          findings: entry.security.findings,
        });
        console.warn(
          `[community] BLOCKED ${entry.id} (${entry.fullName}): ${entry.security.findings.map((f) => f.code).join(', ')}`,
        );
        continue;
      }
      seenCommunityIds.add(entry.id);
      communityEntries.push(entry);
      console.log(
        `[community] ${entry.id}@${entry.version} (${entry.commit.slice(0, 7)}) sast=${entry.security.level} findings=${entry.security.findings.length}`,
      );
    } catch (err) {
      console.error(`[community] SKIP ${repo.full_name}: ${err.message}`);
    }
  }
  communityEntries.sort((a, b) => (b.stars - a.stars) || a.id.localeCompare(b.id));
  blockedEntries.sort((a, b) => a.fullName.localeCompare(b.fullName));

  const generatedAt = new Date().toISOString();
  const registry = {
    schemaVersion: SCHEMA_VERSION,
    keyId: KEY_ID,
    generatedAt,
    official: officialEntries,
    community: communityEntries,
    blocked: blockedEntries,
    stats: {
      officialCount: officialEntries.length,
      communityCount: communityEntries.length,
      blockedCount: blockedEntries.length,
    },
  };

  fs.mkdirSync(DIST_DIR, { recursive: true });
  const payloadText = JSON.stringify(registry, null, 2) + '\n';
  const payloadBuf = Buffer.from(payloadText, 'utf8');
  fs.writeFileSync(path.join(DIST_DIR, 'registry.json'), payloadBuf);

  let sigObj = null;
  const signingKeyPem = (process.env.REGISTRY_SIGNING_KEY || '').trim();
  if (signingKeyPem) {
    const privateKey = crypto.createPrivateKey(signingKeyPem);
    const sigBuf = crypto.sign(null, payloadBuf, privateKey);
    const sha256 = crypto.createHash('sha256').update(payloadBuf).digest('hex');
    sigObj = {
      algorithm: 'ed25519',
      keyId: KEY_ID,
      sha256,
      signature: sigBuf.toString('base64'),
      signedAt: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(DIST_DIR, 'registry.sig'), JSON.stringify(sigObj, null, 2) + '\n', 'utf8');
    console.log(`[build-registry] Signed registry.json (sha256=${sha256.slice(0, 16)}...)`);
  } else {
    console.log('[build-registry] REGISTRY_SIGNING_KEY not set; skipped signing.');
  }

  let pubKeyFingerprint = '';
  if (fs.existsSync(PUBLIC_KEY_PATH)) {
    const pubKeyPem = fs.readFileSync(PUBLIC_KEY_PATH, 'utf8');
    fs.writeFileSync(path.join(DIST_DIR, 'public-key.pem'), pubKeyPem, 'utf8');
    const spkiB64 = pubKeyPem
      .replace(/-----BEGIN PUBLIC KEY-----/g, '')
      .replace(/-----END PUBLIC KEY-----/g, '')
      .replace(/\s+/g, '');
    pubKeyFingerprint = crypto.createHash('sha256').update(Buffer.from(spkiB64, 'base64')).digest('hex');
  }

  for (const assetName of ['logo.svg', 'logo.png']) {
    const srcAsset = path.join(ASSETS_DIR, assetName);
    if (fs.existsSync(srcAsset)) {
      fs.copyFileSync(srcAsset, path.join(DIST_DIR, assetName));
    }
  }

  fs.writeFileSync(
    path.join(DIST_DIR, 'index.html'),
    renderIndexHtml(registry, sigObj, pubKeyFingerprint),
    'utf8',
  );
  // Prevent GitHub Pages Jekyll processing
  fs.writeFileSync(path.join(DIST_DIR, '.nojekyll'), '', 'utf8');

  console.log(
    `[build-registry] Done: official=${registry.stats.officialCount} community=${registry.stats.communityCount} blocked=${registry.stats.blockedCount}`,
  );
}

function isDirectRun() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  main().catch((err) => {
    console.error('[build-registry] Fatal error:', err);
    process.exit(1);
  });
}
