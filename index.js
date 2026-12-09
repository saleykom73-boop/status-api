const http = require('http');
const net = require('net');
const dgram = require('dgram');
const { WebSocketServer } = require('ws');

const UUID = (process.env.UUID || 'f9b81e97-05fb-4a21-8d8d-0b3cbf2a120f').replace(/-/g, '');
const WSPATH = process.env.WSPATH || '/api-65f553cd5fc2';
const PORT = process.env.PORT || 3000;
const uid = Buffer.from(UUID, 'hex');
const HIGH = 4 * 1024 * 1024;

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ status: 'ok', time: new Date().toISOString() }));
});
server.keepAliveTimeout = 65000;

const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: 64 * 1024 * 1024,
  handleProtocols: (protos) => protos.values().next().value || false });

const HUPATH = process.env.HUPATH || '/hu-65f553cd5fc2';
const { EventEmitter } = require('events');
function rawConn(sock) {
  const c = new EventEmitter();
  c.readyState = 1; c._socket = sock;
  Object.defineProperty(c, 'bufferedAmount', { get: () => sock.writableLength });
  c.send = (b) => { if (c.readyState === 1) sock.write(b); };
  c.close = () => { c.readyState = 3; sock.end(); };
  c.terminate = () => { c.readyState = 3; sock.destroy(); };
  sock.on('data', d => c.emit('message', d));
  sock.on('close', () => { c.readyState = 3; c.emit('close'); });
  sock.on('error', () => {});
  return c;
}
server.on('upgrade', (req, sock, head) => {
  if (req.url.startsWith(HUPATH)) {
    sock.setNoDelay(true);
    let early = null;
    const p = req.headers['sec-websocket-protocol'];
    if (p && p.length > 16) { try { early = Buffer.from(p.split(',')[0].trim(), 'base64url'); } catch (e) {} }
    const key = req.headers['sec-websocket-key'] || '';
    const acc = require('crypto').createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    sock.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ' + acc + '\r\n' + (p ? 'Sec-WebSocket-Protocol: ' + p.split(',')[0].trim() + '\r\n' : '') + '\r\n');
    const c = rawConn(sock);
    if (head && head.length) { early = early ? Buffer.concat([early, head]) : Buffer.from(head); }
    handle(c, early);
    return;
  }
  if (!req.url.startsWith(WSPATH)) { sock.destroy(); return; }
  sock.setNoDelay(true);
  let early = null;
  const p = req.headers['sec-websocket-protocol'];
  if (p && p.length > 16) { try { early = Buffer.from(p.split(',')[0].trim(), 'base64url'); } catch (e) {} }
  wss.handleUpgrade(req, sock, head, ws => handle(ws, early));
});

function readAddr(b, i) {
  const t = b[i++]; let host;
  if (t === 1) { host = Array.from(b.subarray(i, i + 4)).join('.'); i += 4; }
  else if (t === 2) { const l = b[i++]; host = b.subarray(i, i + l).toString(); i += l; }
  else if (t === 3) { host = b.subarray(i, i + 16).toString('hex').match(/.{4}/g).join(':'); i += 16; }
  else throw new Error('atyp');
  return [host, i];
}
function writeAddr(host, port) {
  const pb = Buffer.alloc(2); pb.writeUInt16BE(port);
  if (net.isIPv4(host)) return Buffer.concat([pb, Buffer.from([1]), Buffer.from(host.split('.').map(Number))]);
  if (net.isIPv6(host)) { const s = require('net').SocketAddress ? null : null;
    const parts = expand6(host); return Buffer.concat([pb, Buffer.from([3]), parts]); }
  return Buffer.concat([pb, Buffer.from([2, host.length]), Buffer.from(host)]);
}
function expand6(h) { let [a, b] = h.split('::'); a = a ? a.split(':') : []; b = b !== undefined ? (b ? b.split(':') : []) : [];
  const full = h.includes('::') ? [...a, ...Array(8 - a.length - b.length).fill('0'), ...b] : a;
  const out = Buffer.alloc(16); full.forEach((x, k) => out.writeUInt16BE(parseInt(x || '0', 16), k * 2)); return out; }

function send(ws, buf) { if (ws.readyState === 1) ws.send(buf); }

function handle(ws, early) {
  ws.on('error', () => {});
  let started = false;
  const onFirst = (msg) => {
    if (started) return; started = true;
    try {
      msg = Buffer.from(msg);
      const ver = msg[0];
      if (!msg.subarray(1, 17).equals(uid)) { ws.terminate(); return; }
      let i = 17 + 1 + msg[17];
      const cmd = msg[i++];
      send(ws, Buffer.from([ver, 0]));
      if (cmd === 3) return mux(ws, msg.subarray(i));
      const port = msg.readUInt16BE(i); i += 2;
      let host; [host, i] = readAddr(msg, i);
      const rest = msg.subarray(i);
      if (cmd === 2) return udp(ws, host, port, rest);
      tcp(ws, host, port, rest);
    } catch (e) { ws.terminate(); }
  };
  if (early && early.length) onFirst(early); else ws.once('message', onFirst);
}

function tcp(ws, host, port, first) {
  const remote = net.connect({ host, port });
  remote.setNoDelay(true);
  if (first.length) remote.write(first);
  ws.on('message', d => { if (!remote.write(d)) { ws._socket.pause(); remote.once('drain', () => ws._socket.resume()); } });
  remote.on('data', d => { send(ws, d); if (ws.bufferedAmount > HIGH) { remote.pause(); waitDrain(ws, () => remote.resume()); } });
  remote.on('end', () => ws.close());
  remote.on('error', () => ws.terminate());
  ws.on('close', () => remote.destroy());
}
function waitDrain(ws, cb) { const t = setInterval(() => { if (ws.readyState !== 1 || ws.bufferedAmount < HIGH / 4) { clearInterval(t); cb(); } }, 20); }

function udp(ws, host, port, first) {
  const s = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
  let buf = Buffer.alloc(0);
  const feed = d => { buf = Buffer.concat([buf, d]);
    while (buf.length >= 2) { const l = buf.readUInt16BE(0); if (buf.length < 2 + l) break; s.send(buf.subarray(2, 2 + l), port, host); buf = buf.subarray(2 + l); } };
  s.on('message', m => { const h = Buffer.alloc(2); h.writeUInt16BE(m.length); send(ws, Buffer.concat([h, m])); });
  s.on('error', () => {});
  if (first.length) feed(first);
  ws.on('message', d => feed(Buffer.from(d)));
  ws.on('close', () => { try { s.close(); } catch (e) {} });
}

// ---- Mux.Cool (Xray mux) ----
function mux(ws, first) {
  const sessions = new Map();
  let buf = Buffer.alloc(0);
  const frame = (id, status, data, extraMeta) => {
    const meta = Buffer.alloc(4); meta.writeUInt16BE(id, 0); meta[2] = status; meta[3] = data ? 1 : 0;
    const m = extraMeta ? Buffer.concat([meta, extraMeta]) : meta;
    const ml = Buffer.alloc(2); ml.writeUInt16BE(m.length);
    if (!data) return Buffer.concat([ml, m]);
    const dl = Buffer.alloc(2); dl.writeUInt16BE(data.length);
    return Buffer.concat([ml, m, dl, data]);
  };
  const sendData = (id, data, extra) => { for (let o = 0; o < data.length; o += 65000) send(ws, frame(id, 2, data.subarray(o, o + 65000), extra)); };
  const end = (id) => { if (sessions.has(id)) { sessions.delete(id); send(ws, frame(id, 3, null)); } };

  const onFrame = (meta, data) => {
    const id = meta.readUInt16BE(0), st = meta[2];
    if (st === 1) {
      const network = meta[4]; let i = 5;
      const port = meta.readUInt16BE(i); i += 2;
      let host; [host, i] = readAddr(meta, i);
      if (network === 1) {
        const sock = net.connect({ host, port }); sock.setNoDelay(true);
        const s = { type: 'tcp', sock }; sessions.set(id, s);
        sock.on('data', d => { sendData(id, d); if (ws.bufferedAmount > HIGH) { sock.pause(); waitDrain(ws, () => sock.resume()); } });
        sock.on('end', () => end(id)); sock.on('error', () => end(id)); sock.on('close', () => end(id));
        if (data) sock.write(data);
      } else {
        const sock = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
        const s = { type: 'udp', sock, host, port }; sessions.set(id, s);
        sock.on('message', (m, rinfo) => sendData(id, m, Buffer.concat([Buffer.from([2]), writeAddr(rinfo.address, rinfo.port)])));
        sock.on('error', () => end(id));
        if (data) sock.send(data, port, host);
      }
    } else if (st === 2) {
      const s = sessions.get(id); if (!s || !data) return;
      if (s.type === 'tcp') s.sock.write(data);
      else {
        let host = s.host, port = s.port;
        if (meta.length > 4 && meta[4] === 2) { try { port = meta.readUInt16BE(5); [host] = readAddr(meta, 7); } catch (e) {} }
        s.sock.send(data, port, host);
      }
    } else if (st === 3) {
      const s = sessions.get(id); if (s) { sessions.delete(id); try { s.type === 'tcp' ? s.sock.destroy() : s.sock.close(); } catch (e) {} }
    }
  };
  const feed = d => {
    buf = buf.length ? Buffer.concat([buf, d]) : d;
    for (;;) {
      if (buf.length < 2) break;
      const ml = buf.readUInt16BE(0); if (buf.length < 2 + ml) break;
      const meta = buf.subarray(2, 2 + ml); let off = 2 + ml, data = null;
      if (meta[3] & 1) { if (buf.length < off + 2) break; const dl = buf.readUInt16BE(off); if (buf.length < off + 2 + dl) break; data = Buffer.from(buf.subarray(off + 2, off + 2 + dl)); off += 2 + dl; }
      try { onFrame(Buffer.from(meta), data); } catch (e) {}
      buf = buf.subarray(off);
    }
  };
  if (first.length) feed(Buffer.from(first));
  ws.on('message', d => feed(Buffer.from(d)));
  ws.on('close', () => { for (const s of sessions.values()) { try { s.type === 'tcp' ? s.sock.destroy() : s.sock.close(); } catch (e) {} } sessions.clear(); });
}

server.listen(PORT, '0.0.0.0', () => console.log('listening on ' + PORT));
