// Decrypt WorkBuddy's sym-v1 field locally using the installed app's runtime.
// Input and output travel over pipes; no credential or key is written to disk.
const crypto = require('crypto');
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => { input += chunk; if (input.length > 65536) process.exit(1); });
process.stdin.on('end', () => {
  try {
    const field = JSON.parse(input);
    if (field.$wbEncrypted !== 1) throw Error('unsupported field');
    const box = JSON.parse(Buffer.from(field.envelope, 'base64').toString('utf8'));
    if (box.suite !== 1 || !/^[a-f0-9]{16}$/.test(box.keyId)) throw Error('unsupported envelope');
    const storage = process._linkedBinding('electron_browser_workbuddy_storage');
    const secret = JSON.parse(storage.loggerGet()).atRestSecretKey;
    if (typeof secret !== 'string' || Buffer.from(secret, 'base64').length !== 32) throw Error('key unavailable');
    const key = crypto.createHash('sha256').update(secret, 'utf8').digest();
    if (crypto.createHash('sha256').update(key).digest('hex').slice(0, 16) !== box.keyId) throw Error('key mismatch');
    const part = text => { const bytes = Buffer.from(text); const n = Buffer.alloc(4); n.writeUInt32BE(bytes.length); return Buffer.concat([n, bytes]); };
    const aad = Buffer.concat([Buffer.from('WB-AAD\0'), Buffer.from([1]), part('WBEV1'), part('sym-v1'), Buffer.from([0, 0, 0, 1]), part(box.keyId), Buffer.from([2, 0, 0])]);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.nonce, 'base64'));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(box.authTag, 'base64'));
    const token = Buffer.concat([decipher.update(Buffer.from(box.ciphertext, 'base64')), decipher.final()]).toString('utf8');
    key.fill(0);
    if (!token || !/^[A-Za-z0-9._~+\/-]+=*$/.test(token)) throw Error('invalid token');
    process.stdout.write(JSON.stringify({token}));
  } catch (_) {
    process.stderr.write('无法解密登录态；请确认 WorkBuddy 已安装、已登录且版本兼容。');
    process.exitCode = 1;
  }
});
