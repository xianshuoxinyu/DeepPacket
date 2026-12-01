// 生成 samples/demo.pcap：DNS + TCP 握手 + HTTP + TLS + NTP + 一次重传
// 运行：node scripts/gen-demo-pcap.mjs
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const outDir = path.join(root, 'samples')
fs.mkdirSync(outDir, { recursive: true })

const CLIENT_IP = '192.168.1.100'
const SERVER_IP = '93.184.216.34'
const DNS_IP = '8.8.8.8'
const CLIENT_MAC = '02:00:00:00:00:01'
const SERVER_MAC = '02:00:00:00:00:02'
const DNS_MAC = '02:00:00:00:00:03'

const ipBytes = (ip) => Buffer.from(ip.split('.').map(Number))
const macBytes = (mac) => Buffer.from(mac.split(':').map((h) => parseInt(h, 16)))

function checksum(buf) {
  let sum = 0
  for (let i = 0; i + 1 < buf.length; i += 2) sum += buf.readUInt16BE(i)
  if (buf.length % 2) sum += buf[buf.length - 1] << 8
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16)
  return ~sum & 0xffff
}

function eth(dstMac, srcMac, type) {
  return Buffer.concat([macBytes(dstMac), macBytes(srcMac), Buffer.from([type >> 8, type & 0xff])])
}

function ipv4(src, dst, proto, payload, ident) {
  const hdr = Buffer.alloc(20)
  hdr[0] = 0x45
  hdr.writeUInt16BE(20 + payload.length, 2)
  hdr.writeUInt16BE(ident & 0xffff, 4)
  hdr.writeUInt16BE(0x4000, 6)
  hdr[8] = 64
  hdr[9] = proto
  ipBytes(src).copy(hdr, 12)
  ipBytes(dst).copy(hdr, 16)
  hdr.writeUInt16BE(checksum(hdr), 10)
  return Buffer.concat([hdr, payload])
}

function tcp(src, dst, sport, dport, seq, ack, flags, payload = Buffer.alloc(0)) {
  const hdr = Buffer.alloc(20)
  hdr.writeUInt16BE(sport, 0)
  hdr.writeUInt16BE(dport, 2)
  hdr.writeUInt32BE(seq >>> 0, 4)
  hdr.writeUInt32BE(ack >>> 0, 8)
  hdr[12] = 5 << 4
  hdr[13] = flags
  hdr.writeUInt16BE(65535, 14)
  const len = 20 + payload.length
  const pseudo = Buffer.concat([
    ipBytes(src), ipBytes(dst),
    Buffer.from([0, 6, (len >> 8) & 0xff, len & 0xff]),
  ])
  const seg = Buffer.concat([hdr, payload])
  seg.writeUInt16BE(checksum(Buffer.concat([pseudo, seg])), 16)
  return seg
}

function udp(src, dst, sport, dport, payload) {
  const hdr = Buffer.alloc(8)
  hdr.writeUInt16BE(sport, 0)
  hdr.writeUInt16BE(dport, 2)
  hdr.writeUInt16BE(8 + payload.length, 4)
  const len = 8 + payload.length
  const pseudo = Buffer.concat([
    ipBytes(src), ipBytes(dst),
    Buffer.from([0, 17, (len >> 8) & 0xff, len & 0xff]),
  ])
  const seg = Buffer.concat([hdr, payload])
  seg.writeUInt16BE(checksum(Buffer.concat([pseudo, seg])), 6)
  return seg
}

function frame(srcMac, dstMac, srcIp, dstIp, proto, l4, ident) {
  return Buffer.concat([eth(dstMac, srcMac, 0x0800), ipv4(srcIp, dstIp, proto, l4, ident)])
}

function dnsName(name) {
  return Buffer.concat(name.split('.').map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)])))
}

function dnsQuery(name, id) {
  return Buffer.concat([
    Buffer.from([id >> 8, id & 0xff, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    dnsName(name), Buffer.from([0, 0, 1, 0, 1]),
  ])
}

function dnsResponse(name, id, answerIp) {
  return Buffer.concat([
    Buffer.from([id >> 8, id & 0xff, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]),
    dnsName(name), Buffer.from([0, 0, 1, 0, 1]),
    Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04]),
    ipBytes(answerIp),
  ])
}

const httpGet = Buffer.from(
  'GET /demo HTTP/1.1\r\nHost: example.com\r\nUser-Agent: DeepPacket-Demo/1.0\r\nAccept: */*\r\n\r\n'
)
const httpOk = Buffer.from(
  'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 18\r\nConnection: close\r\n\r\nDeepPacket demo OK'
)
// 最小 TLS 记录（ClientHello 头部特征），用于演示 TLS 识别
const tlsHello = Buffer.concat([
  Buffer.from([0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03]),
  Buffer.alloc(32, 0x11),
  Buffer.from([0x00, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02]),
])
const ntp = Buffer.alloc(48)
ntp[0] = 0x1b

const base = 1764576000 // 2026-12-01 12:00:00 UTC
let tick = 0
const packets = []
const add = (data) => packets.push({ ts: base + tick * 0.05, data })

add(frame(CLIENT_MAC, DNS_MAC, CLIENT_IP, DNS_IP, 17, udp(CLIENT_IP, DNS_IP, 53000, 53, dnsQuery('example.com', 0x1234)), 1))
add(frame(DNS_MAC, CLIENT_MAC, DNS_IP, CLIENT_IP, 17, udp(DNS_IP, CLIENT_IP, 53, 53000, dnsResponse('example.com', 0x1234, SERVER_IP)), 2))

// TCP 握手
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1000, 0, 0x02), 3))
add(frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, 80, 53100, 5000, 1001, 0x12), 4))
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1001, 5001, 0x10), 5))

// HTTP 请求 + 一次重传（相同 seq）
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1001, 5001, 0x18, httpGet), 6))
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1001, 5001, 0x18, httpGet), 7))
add(frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, 80, 53100, 5001, 1001 + httpGet.length, 0x18, httpOk), 8))
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1001 + httpGet.length, 5001 + httpOk.length, 0x10), 9))
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1001 + httpGet.length, 5001 + httpOk.length, 0x11), 10))
add(frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, 80, 53100, 5001 + httpOk.length, 1002 + httpGet.length, 0x11), 11))
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53100, 80, 1002 + httpGet.length, 5002 + httpOk.length, 0x10), 12))

// TLS 会话
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53101, 443, 7000, 0, 0x02), 13))
add(frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, 443, 53101, 9000, 7001, 0x12), 14))
add(frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, 53101, 443, 7001, 9001, 0x18, tlsHello), 15))
add(frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, 443, 53101, 9001, 7001 + tlsHello.length, 0x18, Buffer.from([0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])), 16))

// NTP
add(frame(CLIENT_MAC, DNS_MAC, CLIENT_IP, DNS_IP, 17, udp(CLIENT_IP, DNS_IP, 53102, 123, ntp), 17))

const global = Buffer.alloc(24)
global.writeUInt32LE(0xa1b2c3d4, 0)
global.writeUInt16LE(2, 4)
global.writeUInt16LE(4, 6)
global.writeUInt32LE(0, 8)
global.writeUInt32LE(0, 12)
global.writeUInt32LE(65535, 16)
global.writeUInt32LE(1, 20)

const chunks = [global]
for (const p of packets) {
  const h = Buffer.alloc(16)
  h.writeUInt32LE(Math.floor(p.ts), 0)
  h.writeUInt32LE(Math.round((p.ts % 1) * 1e6), 4)
  h.writeUInt32LE(p.data.length, 8)
  h.writeUInt32LE(p.data.length, 12)
  chunks.push(h, p.data)
}

const out = path.join(outDir, 'demo.pcap')
fs.writeFileSync(out, Buffer.concat(chunks))
console.log(`wrote ${out} (${packets.length} packets, ${fs.statSync(out).size} bytes)`)
