// TLS credential profile validation for Ringtrust relay (council §9, review 03 F9).
import net from 'node:net';
import { X509Certificate, createPrivateKey } from 'node:crypto';

export interface TlsValidationResult {
  cert: Buffer;
  key: Buffer;
  info: {
    subject: string;
    keyType: string;
    curve: string | null;
    signatureAlgorithm: string;
    chainLength: number;
    chain: { subject: string; keyType: string; curve: string | null; signatureAlgorithm: string; validFrom: string; validTo: string; fingerprint256: string }[];
    validFrom: string;
    validTo: string;
    fingerprint256: string;
  };
}

const OID_NAMES: Record<string, string> = {
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.3.101.112': 'Ed25519',
};

function readTlv(buf: Uint8Array, offset: number): { tag: number; headerLen: number; len: number; next: number } {
  if (offset >= buf.length) throw new Error('truncated DER');
  const tag = buf[offset];
  let pos = offset + 1;
  if (pos >= buf.length) throw new Error('truncated DER length');
  const b = buf[pos++];
  let len = 0;
  if ((b & 0x80) === 0) {
    len = b;
  } else {
    const count = b & 0x7f;
    if (count === 0 || count > 4 || pos + count > buf.length) throw new Error('invalid DER length');
    for (let i = 0; i < count; i++) len = (len << 8) | buf[pos++];
  }
  if (pos + len > buf.length) throw new Error('DER element exceeds buffer');
  return { tag, headerLen: pos - offset, len, next: pos + len };
}

function decodeOid(bytes: Uint8Array): string {
  if (!bytes.length) throw new Error('empty OID');
  const first = bytes[0];
  const arcs = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i++) {
    val = (val << 7) | (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      arcs.push(val);
      val = 0;
    }
  }
  return arcs.join('.');
}

/** Extract the outer X.509 Certificate.signatureAlgorithm OID from DER bytes. */
export function certSignatureAlgorithm(cert: X509Certificate): string {
  const der = cert.raw;
  const outer = readTlv(der, 0);
  if (outer.tag !== 0x30) throw new Error('expected Certificate SEQUENCE');
  const tbs = readTlv(der, outer.headerLen);
  if (tbs.tag !== 0x30) throw new Error('expected TBSCertificate SEQUENCE');
  const sigAlg = readTlv(der, tbs.next);
  if (sigAlg.tag !== 0x30) throw new Error('expected AlgorithmIdentifier SEQUENCE');
  const oidTlv = readTlv(der, tbs.next + sigAlg.headerLen);
  if (oidTlv.tag !== 0x06) throw new Error('expected OID in signatureAlgorithm');
  const oid = decodeOid(der.subarray(tbs.next + sigAlg.headerLen + oidTlv.headerLen, oidTlv.next));
  return OID_NAMES[oid] ?? oid;
}

export function splitPemCerts(pemBuf: Buffer, label = 'RT_TLS_CERT'): X509Certificate[] {
  const text = pemBuf.toString('utf8');
  const matches = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!matches || matches.length === 0) throw new Error(`no PEM certificates found in ${label}`);
  const leftover = text.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '').trim();
  if (leftover.length > 0) throw new Error(`unexpected trailing data in ${label}`);
  return matches.map((m) => new X509Certificate(m));
}

export function stripPort(host: string): string {
  if (host.startsWith('[')) return host.replace(/:\d+$/, '');
  if (net.isIP(host) !== 0) return host;
  return host.replace(/:\d+$/, '');
}

function checkSanOnlyHost(leaf: X509Certificate, host: string): boolean {
  const raw = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (net.isIP(raw) !== 0) return Boolean(leaf.checkIP(raw));
  return Boolean(leaf.checkHost(raw, { subject: 'never' }));
}

function validateCertProfile(c: X509Certificate, label: string, now: number) {
  const from = c.validFromDate.getTime();
  const to = c.validToDate.getTime();
  if (!Number.isFinite(from) || now < from) throw new Error(`${label} not yet valid (validFrom ${c.validFrom})`);
  if (!Number.isFinite(to) || now > to) throw new Error(`${label} expired (validTo ${c.validTo})`);
  const keyType = c.publicKey.asymmetricKeyType ?? 'unknown';
  const curve = (c.publicKey.asymmetricKeyDetails as { namedCurve?: string } | undefined)?.namedCurve ?? null;
  if (keyType !== 'ec' || curve !== 'prime256v1') {
    throw new Error(`${label} key is ${keyType}:${curve ?? 'none'}, expected ECDSA P-256 (prime256v1)`);
  }
  const sigAlg = certSignatureAlgorithm(c);
  if (sigAlg !== 'ecdsa-with-SHA256') {
    throw new Error(`${label} signature algorithm is ${sigAlg}, expected ecdsa-with-SHA256`);
  }
  return { keyType, curve, sigAlg };
}

export function validateTlsCredentials(opts: {
  certBuf: Buffer;
  keyBuf: Buffer;
  origin: string;
  allowedHosts?: string[];
  caBuf?: Buffer;
  nowMs?: number;
}): TlsValidationResult {
  const originUrl = new URL(opts.origin);
  if (originUrl.protocol !== 'https:') throw new Error('TLS enabled but RT_ORIGIN is not https://');
  const now = opts.nowMs ?? Date.now();
  const chain = splitPemCerts(opts.certBuf);
  const leaf = chain[0];
  if (!leaf.checkPrivateKey(createPrivateKey(opts.keyBuf))) throw new Error('TLS key does not match leaf certificate');

  const hosts = new Set<string>([originUrl.hostname, ...(opts.allowedHosts ?? []).map(stripPort)]);
  for (const h of hosts) {
    if (!checkSanOnlyHost(leaf, h)) throw new Error(`leaf certificate SAN does not cover ${h}`);
  }

  const chainInfo: TlsValidationResult['info']['chain'] = [];
  for (let i = 0; i < chain.length; i++) {
    const c = chain[i];
    const { keyType, curve, sigAlg } = validateCertProfile(c, `certificate[${i}]`, now);
    chainInfo.push({
      subject: c.subject,
      keyType,
      curve,
      signatureAlgorithm: sigAlg,
      validFrom: c.validFrom,
      validTo: c.validTo,
      fingerprint256: c.fingerprint256,
    });
  }

  // Verify issuer signatures along the served PEM chain (and self-signed / optional CA root).
  for (let i = 0; i < chain.length - 1; i++) {
    if (!chain[i].checkIssued(chain[i + 1])) throw new Error(`certificate[${i}] issuer does not match certificate[${i + 1}]`);
    if (!chain[i].verify(chain[i + 1].publicKey)) throw new Error(`certificate[${i}] signature failed verification against chain[${i + 1}]`);
  }
  const top = chain[chain.length - 1];
  if (top.checkIssued(top)) {
    if (!top.verify(top.publicKey)) throw new Error('self-signed certificate failed signature verification');
  }
  if (opts.caBuf) {
    const cas = splitPemCerts(opts.caBuf, 'RT_TLS_CA');
    const issuer = cas.find((ca) => top.checkIssued(ca) && top.verify(ca.publicKey));
    if (!issuer) throw new Error('top certificate in chain failed verification against RT_TLS_CA');
    validateCertProfile(issuer, 'CA certificate', now);
    if (issuer.checkIssued(issuer) && !issuer.verify(issuer.publicKey)) {
      throw new Error('CA certificate failed self-signature verification');
    }
  }

  return {
    cert: opts.certBuf,
    key: opts.keyBuf,
    info: {
      subject: leaf.subject,
      keyType: chainInfo[0].keyType,
      curve: chainInfo[0].curve,
      signatureAlgorithm: chainInfo[0].signatureAlgorithm,
      chainLength: chain.length,
      chain: chainInfo,
      validFrom: leaf.validFrom,
      validTo: leaf.validTo,
      fingerprint256: leaf.fingerprint256,
    },
  };
}
