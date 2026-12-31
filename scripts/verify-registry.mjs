import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const registryPath = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(rootDir, 'dist', 'registry.json');
const sigPath = process.argv[3]
  ? path.resolve(process.argv[3])
  : path.join(rootDir, 'dist', 'registry.sig');
const pubKeyPath = process.argv[4]
  ? path.resolve(process.argv[4])
  : path.join(rootDir, 'public-key.pem');

const payloadBuf = fs.readFileSync(registryPath);
const sigObj = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
const pubKeyPem = fs.readFileSync(pubKeyPath, 'utf8');

if (sigObj.algorithm !== 'ed25519') {
  throw new Error(`Unsupported signature algorithm: ${sigObj.algorithm}`);
}

const actualSha256 = crypto.createHash('sha256').update(payloadBuf).digest('hex');
if (sigObj.sha256 !== actualSha256) {
  throw new Error(`SHA-256 mismatch: sig=${sigObj.sha256} actual=${actualSha256}`);
}

const registry = JSON.parse(payloadBuf.toString('utf8'));
if (sigObj.keyId !== registry.keyId) {
  throw new Error(`keyId mismatch: sig=${sigObj.keyId} registry=${registry.keyId}`);
}

const signatureBuf = Buffer.from(sigObj.signature, 'base64');
const ok = crypto.verify(null, payloadBuf, pubKeyPem, signatureBuf);
if (!ok) {
  throw new Error('Ed25519 signature verification FAILED');
}

console.log(
  `[verify-registry] OK keyId=${sigObj.keyId} sha256=${actualSha256.slice(0, 16)}... official=${registry.stats?.officialCount} community=${registry.stats?.communityCount} blocked=${registry.stats?.blockedCount}`,
);
