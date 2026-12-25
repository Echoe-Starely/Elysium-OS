import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const prefixBytes = 1858 * 1024 ** 2;
const tailBytes = 1024 ** 2;

function requireValue(value, message) {
  if (!value) throw new Error(message);
}

export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function sign(value, token) {
  return crypto.createHmac('sha256', Buffer.from(token, 'hex')).update(canonical(value)).digest('hex');
}

function authenticate(value, token) {
  const { mac, ...unsigned } = value;
  requireValue(typeof mac === 'string' && /^[a-f0-9]{64}$/.test(mac), 'invalid authentication field');
  requireValue(crypto.timingSafeEqual(Buffer.from(mac, 'hex'), Buffer.from(sign(unsigned, token), 'hex')), 'authentication failed');
  return unsigned;
}

class Reader {
  constructor(socket) {
    this.iterator = socket[Symbol.asyncIterator]();
    this.buffer = Buffer.alloc(0);
  }

  async read(length) {
    const chunks = [];
    let remaining = length;
    while (remaining > 0) {
      if (this.buffer.length === 0) {
        const next = await this.iterator.next();
        requireValue(!next.done, 'backup stream ended early');
        this.buffer = next.value;
      }
      const count = Math.min(remaining, this.buffer.length);
      chunks.push(this.buffer.subarray(0, count));
      this.buffer = this.buffer.subarray(count);
      remaining -= count;
    }
    return Buffer.concat(chunks, length);
  }
}

function writeDurably(file, bytes) {
  const fd = fs.openSync(file, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function createPrivateDirectory(directory) {
  fs.mkdirSync(directory, { mode: 0o700 });
  if (process.platform !== 'win32') return;
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$identity = [Security.Principal.WindowsIdentity]::GetCurrent().User',
    '$acl = [Security.AccessControl.DirectorySecurity]::new()',
    '$acl.SetAccessRuleProtection($true, $false)',
    '$rule = [Security.AccessControl.FileSystemAccessRule]::new($identity, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")',
    '$acl.AddAccessRule($rule)',
    '[IO.Directory]::SetAccessControl($env:ELYSIUM_RAM_BACKUP_ACL_DIR, $acl)',
  ].join('\n');
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: { ...process.env, ELYSIUM_RAM_BACKUP_ACL_DIR: directory }, encoding: 'utf8', windowsHide: true,
  });
  requireValue(result.status === 0, `cannot restrict backup directory access: ${result.stderr}`);
}

export async function receiveBackup(socket, options) {
  const reader = new Reader(socket);
  requireValue((await reader.read(8)).equals(Buffer.from('ELYRAM1\0')), 'invalid backup protocol');
  const envelopeLength = (await reader.read(4)).readUInt32LE();
  requireValue(envelopeLength > 0 && envelopeLength <= 128 * 1024, 'invalid backup envelope size');
  const encoded = await reader.read(envelopeLength);
  requireValue(encoded.every(byte => byte < 128), 'backup envelope must be ASCII JSON');
  const envelope = authenticate(JSON.parse(encoded.toString('ascii')), options.token);
  requireValue(envelope.sessionId === options.sessionId && /^[a-f0-9]{32}$/.test(envelope.nonce), 'backup session differs');
  requireValue(typeof envelope.manifestText === 'string' && /^[\x00-\x7f]*$/.test(envelope.manifestText), 'manifest must be ASCII JSON');
  const manifestBytes = Buffer.from(envelope.manifestText);
  const manifestSha256 = crypto.createHash('sha256').update(manifestBytes).digest('hex');
  requireValue(manifestSha256 === envelope.manifestSha256, 'manifest digest differs');
  const manifest = JSON.parse(envelope.manifestText);
  requireValue(manifest.schemaVersion === 1 && manifest.capacityBytes === options.capacityBytes, 'backup geometry differs');
  requireValue(manifest.oldLayout?.diskGuid === options.diskGuid, 'backup disk identity differs');
  const expected = [
    ['occupied-prefix.bin', 0, prefixBytes],
    ['physical-tail.bin', options.capacityBytes - tailBytes, tailBytes],
  ];
  requireValue(Array.isArray(manifest.regions) && manifest.regions.length === expected.length, 'backup regions differ');
  for (const [index, region] of manifest.regions.entries()) {
    const [file, offset, bytes] = expected[index];
    requireValue(region.file === file && region.offset === offset && region.bytes === bytes && /^[a-f0-9]{64}$/.test(region.sha256), 'backup region identity differs');
  }
  requireValue(!fs.existsSync(options.output), 'backup output already exists');
  createPrivateDirectory(options.output);
  const regions = [];
  for (const region of manifest.regions) {
    const file = path.join(options.output, region.file);
    const fd = fs.openSync(file, 'wx', 0o600);
    const hash = crypto.createHash('sha256');
    try {
      let remaining = region.bytes;
      while (remaining > 0) {
        const block = await reader.read(Math.min(remaining, 1024 * 1024));
        let written = 0;
        while (written < block.length) written += fs.writeSync(fd, block, written);
        hash.update(block);
        remaining -= block.length;
      }
      requireValue(hash.digest('hex') === region.sha256, `backup ${region.file} digest differs`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    // Read from the persisted local file before acknowledging the sender.
    const readback = crypto.createHash('sha256');
    for await (const block of fs.createReadStream(file)) readback.update(block);
    requireValue(readback.digest('hex') === region.sha256, `backup ${region.file} readback differs`);
    regions.push({ file: region.file, bytes: region.bytes, sha256: region.sha256 });
  }
  writeDurably(path.join(options.output, 'backup.json'), manifestBytes);
  const receipt = {
    schemaVersion: 1, status: 'OFFDISK_BACKUP_VERIFIED', sessionId: options.sessionId,
    nonce: envelope.nonce, manifestSha256, regions, persisted: true, filesFsynced: true,
  };
  receipt.mac = sign(receipt, options.token);
  const reply = Buffer.from(JSON.stringify(receipt));
  writeDurably(path.join(options.output, 'receipt.json'), reply);
  const length = Buffer.alloc(4);
  length.writeUInt32LE(reply.length);
  socket.end(Buffer.concat([length, reply]));
  return { status: receipt.status, backupDirectory: options.output, manifestSha256, regions };
}

async function main() {
  const args = process.argv.slice(2);
  const supplied = {};
  for (let index = 0; index < args.length; index += 2) {
    requireValue(args[index].startsWith('--') && args[index + 1], 'expected option and value pairs');
    requireValue(!Object.hasOwn(supplied, args[index]), 'duplicate option');
    supplied[args[index]] = args[index + 1];
  }
  const allowed = ['--host', '--port', '--output', '--disk-guid', '--capacity-bytes', '--session-id', '--token-env', '--key', '--certificate'];
  requireValue(Object.keys(supplied).every(key => allowed.includes(key)), 'unknown receiver option');
  const options = {
    output: path.resolve(supplied['--output'] ?? ''),
    diskGuid: supplied['--disk-guid'], sessionId: supplied['--session-id'],
    capacityBytes: Number(supplied['--capacity-bytes']),
    token: process.env[supplied['--token-env'] ?? 'ELYSIUM_RAM_BACKUP_TOKEN'],
  };
  requireValue(supplied['--output'] && /^[a-f0-9]{64}$/.test(options.token ?? ''), 'private token or output is missing');
  requireValue(/^[a-f0-9]{32}$/.test(options.sessionId ?? ''), 'invalid session identifier');
  requireValue(/^[a-f0-9-]{36}$/.test(options.diskGuid ?? ''), 'invalid disk identifier');
  requireValue(options.capacityBytes === 128035676160, 'receiver requires the verified 128 GB target geometry');
  requireValue(!fs.existsSync(options.output) && fs.realpathSync(path.dirname(options.output)), 'output must be a new local directory');
  const port = Number(supplied['--port']);
  const host = supplied['--host'];
  requireValue(net.isIP(host ?? '') === 4 && Number.isInteger(port) && port > 0 && port < 65536, 'explicit IPv4 address and TCP port required');
  requireValue(fs.statfsSync(path.dirname(options.output)).bavail * fs.statfsSync(path.dirname(options.output)).bsize > prefixBytes + tailBytes + 1024 ** 3, 'insufficient off-disk backup space');
  requireValue(supplied['--key'] && supplied['--certificate'], 'private TLS key and certificate are required');
  const certificate = fs.readFileSync(supplied['--certificate']);
  const certificateSha256 = new crypto.X509Certificate(certificate).fingerprint256.replaceAll(':', '').toLowerCase();
  const server = tls.createServer({ key: fs.readFileSync(supplied['--key']), cert: certificate, minVersion: 'TLSv1.3' });
  const deadline = setTimeout(() => server.close(), 30 * 60 * 1000);
  server.on('secureConnection', socket => {
    server.close();
    socket.setTimeout(120_000, () => socket.destroy(new Error('backup transfer timed out')));
    socket.on('error', error => process.stderr.write(`${error.message}\n`));
    receiveBackup(socket, options).then(result => {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }).catch(error => {
      process.stderr.write(`Backup receiver refused: ${error.message}\n`);
      socket.destroy();
      process.exitCode = 2;
    }).finally(() => clearTimeout(deadline));
  });
  server.on('error', error => { throw error; });
  server.listen(port, host, () => process.stdout.write(`${JSON.stringify({ status: 'WAITING_FOR_BACKUP', host, port, sessionId: options.sessionId, certificateSha256 })}\n`));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 2;
  });
}
