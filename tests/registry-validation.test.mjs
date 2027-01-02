import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  ALLOWED_CAPABILITIES,
  assertOfficialComplete,
  bundleDigest,
  extractCatalogManifestFields,
  isCodeManifest,
  normalizeCapabilities,
  safeFile,
} from '../scripts/build-registry.mjs';

test('任一官方插件校验失败时中止构建，不发布缺失插件的索引', () => {
  assert.doesNotThrow(() => assertOfficialComplete([]));
  assert.throws(
    () => assertOfficialComplete(['prismgate-dev/prismgate-plugin-demo: Unsupported capability: x']),
    /prismgate-plugin-demo/,
  );
});

test('能力白名单包含 transcribe，未知能力会被拒绝', () => {
  assert.equal(ALLOWED_CAPABILITIES.includes('transcribe'), true);
  assert.deepEqual(normalizeCapabilities(['image', 'speech', 'audio', 'transcribe']), [
    'image',
    'speech',
    'audio',
    'transcribe',
  ]);
  assert.throws(() => normalizeCapabilities(['transcribe', 'unknown-cap']), /Unsupported capability/);
});

test('代码插件识别与 SDK isCodeManifest 一致', () => {
  assert.equal(
    isCodeManifest({
      id: 'grok-build',
      adapter: 'grok-build',
      entry: 'index.mjs',
      accountDriver: 'device-oauth',
    }),
    true,
  );
  assert.equal(
    isCodeManifest({
      id: 'autodl',
      adapter: 'autodl',
      entry: 'index.mjs',
      accountDriver: 'api-key',
    }),
    true,
  );
  assert.equal(
    isCodeManifest({
      id: 'quota-radar',
      pluginKind: 'panel',
      entry: 'index.mjs',
    }),
    true,
  );
  assert.equal(
    isCodeManifest({
      id: 'webhook-alerts',
      pluginKind: 'middleware',
      entry: 'index.mjs',
    }),
    true,
  );
  assert.equal(
    isCodeManifest({
      id: 'plain-panel',
      pluginKind: 'panel',
      panel: { label: '声明式面板' },
    }),
    false,
  );
  assert.equal(
    isCodeManifest({
      id: 'tokyo-night-studio',
      pluginKind: 'theme',
      theme: { id: 'tokyo-night-studio' },
    }),
    false,
  );
  assert.equal(
    isCodeManifest({
      id: 'colab',
      adapter: 'colab',
      entry: 'index.mjs',
      accountDriver: 'web',
    }),
    true,
  );
});

test('允许 ipynb，摘要算法与客户端 bundleDigest 一致', () => {
  assert.equal(safeFile('notebooks/MiniMax_H3_A100.ipynb'), true);
  assert.equal(safeFile('index.mjs'), true);
  assert.equal(safeFile('driver.js'), false);
  const files = {
    'index.mjs': 'export default {}\n',
    'notebooks/demo.ipynb': '{"cells":[]}\n',
    'prism-plugin.json': '{"id":"colab"}\n',
  };
  const names = Object.keys(files);
  const expected = createHash('sha256');
  for (const name of [...names].sort()) {
    expected.update(name).update('\0').update(files[name]).update('\0');
  }
  assert.equal(bundleDigest(names, files), expected.digest('hex'));
});

test('新清单字段会被保留，commands 可选字段不会被误拒', () => {
  const fields = extractCatalogManifestFields({
    minHostVersion: '0.1.0',
    mediaHosts: ['*.x.ai', 'assets.grok.com'],
    accountPrompt: { title: '添加账号', identifierLabel: '邮箱' },
    creditsDisplay: { label: '余额', currency: '¥', unit: '元' },
    identityMissingHint: '未识别当前账号',
    panelIcon: 'icons/radar.svg',
    provides: ['quota.read'],
    requires: ['catalog'],
    optionalDependencies: ['sync'],
    contributes: {
      commands: [
        {
          id: 'radar.open',
          title: '打开雷达',
          keywords: ['quota', 'radar'],
          pageKey: 'plugins',
          panelId: 'quota-radar',
          actionId: 'refresh',
        },
      ],
    },
  });
  assert.equal(fields.minHostVersion, '0.1.0');
  assert.deepEqual(fields.mediaHosts, ['*.x.ai', 'assets.grok.com']);
  assert.equal(fields.accountPrompt.title, '添加账号');
  assert.equal(fields.creditsDisplay.currency, '¥');
  assert.equal(fields.identityMissingHint, '未识别当前账号');
  assert.equal(fields.panelIcon, 'icons/radar.svg');
  assert.deepEqual(fields.provides, ['quota.read']);
  assert.deepEqual(fields.contributes.commands[0].keywords, ['quota', 'radar']);
  assert.equal(fields.contributes.commands[0].pageKey, 'plugins');
});

test('命令关键词规则与客户端 SDK 一致', () => {
  const check = (keywords) => () => extractCatalogManifestFields({ contributes: { commands: [{ id: 'a', title: 'A', keywords }] } });
  assert.doesNotThrow(check(['open radar', '配额 雷达']));
  assert.doesNotThrow(check(['a', 'a']));
  assert.throws(check(Array.from({ length: 11 }, (_, i) => 'k' + i)), /keywords/);
  assert.throws(check(['x'.repeat(33)]), /keywords/);
  assert.throws(check([' ']), /keywords/);
});

test('accountPrompt 完整支持 labelField、secretField、hideBaseUrl 与 6 种 extraFields 原语', () => {
  const fields = extractCatalogManifestFields({
    accountPrompt: {
      title: '添加云端账号',
      labelField: { label: '账号备注', placeholder: '主账号' },
      secretField: { label: 'API Token', placeholder: '粘贴 Token' },
      hideBaseUrl: true,
      extraFields: [
        {
          key: 'region',
          label: '区域',
          type: 'select',
          default: 'beijing',
          options: [
            { value: 'beijing', label: '北京', description: '华北区' },
            { value: 'shanghai', label: '上海' },
          ],
        },
        { key: 'timeout', label: '超时', type: 'number', min: 10, max: 300, step: 10, default: '60' },
        { key: 'autoStop', label: '自动关机', type: 'boolean', default: 'true', optional: true },
        { key: 'note', label: '备注', type: 'textarea', optional: true },
      ],
    },
  });
  assert.equal(fields.accountPrompt.hideBaseUrl, true);
  assert.equal(fields.accountPrompt.extraFields.length, 4);
  assert.equal(fields.accountPrompt.extraFields[0].options[0].value, 'beijing');
  assert.throws(
    () =>
      extractCatalogManifestFields({
        accountPrompt: {
          extraFields: [{ key: 'x', label: 'X', type: 'select', options: [{ value: 'a', label: 'A' }], default: 'b' }],
        },
      }),
    /must match options/,
  );
});
