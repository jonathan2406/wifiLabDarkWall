'use strict';

/**
 * Genera un archivo PCAP válido con tráfico TCP simulado.
 * El payload de uno de los paquetes contiene el mensaje de Tavo en texto plano,
 * visible directamente en Wireshark como datos de aplicación.
 *
 * Formato PCAP (little-endian):
 *   Global header (24 bytes)
 *   Por cada paquete:
 *     Packet header  (16 bytes)
 *     Frame data     (variable)
 *
 * Frame data = Ethernet (14) + IPv4 (20) + TCP (20) + payload
 */

const fs = require('fs');
const path = require('path');

// ─── Utilidades de escritura ────────────────────────────────────────────────

function writeUInt32LE(buf, offset, value) {
  buf.writeUInt32LE(value >>> 0, offset);
}

function writeUInt16BE(buf, offset, value) {
  buf.writeUInt16BE(value & 0xffff, offset);
}

function writeUInt16LE(buf, offset, value) {
  buf.writeUInt16LE(value & 0xffff, offset);
}

// ─── Checksum IP/TCP (complemento a 1) ──────────────────────────────────────

function checksum(buf) {
  let sum = 0;
  for (let i = 0; i < buf.length - 1; i += 2) {
    sum += buf.readUInt16BE(i);
  }
  if (buf.length % 2 !== 0) {
    sum += buf[buf.length - 1] << 8;
  }
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return (~sum) & 0xffff;
}

// ─── Constructores de frames ─────────────────────────────────────────────────

function buildEthernetHeader(srcMac, dstMac, ethertype) {
  const buf = Buffer.alloc(14);
  dstMac.copy(buf, 0);
  srcMac.copy(buf, 6);
  writeUInt16BE(buf, 12, ethertype);
  return buf;
}

function buildIPv4Header(srcIp, dstIp, protocol, payloadLength) {
  const totalLen = 20 + payloadLength;
  const buf = Buffer.alloc(20, 0);
  buf[0] = 0x45;                          // Version=4, IHL=5
  buf[1] = 0x00;                          // DSCP/ECN
  writeUInt16BE(buf, 2, totalLen);
  writeUInt16BE(buf, 4, 0x1234);          // Identification
  writeUInt16BE(buf, 6, 0x4000);          // Flags: DF
  buf[8] = 64;                            // TTL
  buf[9] = protocol;
  writeUInt16BE(buf, 10, 0);              // checksum placeholder
  buf.set(srcIp, 12);
  buf.set(dstIp, 16);
  const csum = checksum(buf);
  writeUInt16BE(buf, 10, csum);
  return buf;
}

function buildTCPHeader(srcPort, dstPort, seqNum, ackNum, flags, payload) {
  const tcpBuf = Buffer.alloc(20, 0);
  writeUInt16BE(tcpBuf, 0, srcPort);
  writeUInt16BE(tcpBuf, 2, dstPort);
  tcpBuf.writeUInt32BE(seqNum >>> 0, 4);
  tcpBuf.writeUInt32BE(ackNum >>> 0, 8);
  tcpBuf[12] = 0x50;                      // Data offset = 5 (20 bytes), reserved = 0
  tcpBuf[13] = flags;
  writeUInt16BE(tcpBuf, 14, 65535);       // Window size
  writeUInt16BE(tcpBuf, 16, 0);           // checksum placeholder
  writeUInt16BE(tcpBuf, 18, 0);           // urgent pointer

  // Pseudo-header para el checksum TCP
  const srcIp  = Buffer.from([10, 0, 0, 1]);
  const dstIp  = Buffer.from([10, 0, 0, 2]);
  const pseudoLen = 20 + payload.length;
  const pseudo = Buffer.alloc(12);
  pseudo.set(srcIp, 0);
  pseudo.set(dstIp, 4);
  pseudo[8] = 0;
  pseudo[9] = 6;                          // TCP protocol number
  writeUInt16BE(pseudo, 10, pseudoLen);

  const tcpWithPayload = Buffer.concat([tcpBuf, payload]);
  const csumBuf = Buffer.concat([pseudo, tcpWithPayload]);
  const csum = checksum(csumBuf);
  writeUInt16BE(tcpBuf, 16, csum);
  return tcpBuf;
}

// ─── Construcción de un paquete completo ────────────────────────────────────

function buildPacket(payloadText, srcPort, dstPort, seqNum, ackNum, tcpFlags) {
  const srcMac = Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
  const dstMac = Buffer.from([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
  const srcIp  = Buffer.from([10, 0, 0, 1]);
  const dstIp  = Buffer.from([10, 0, 0, 2]);

  const payload    = Buffer.from(payloadText, 'utf8');
  const eth        = buildEthernetHeader(srcMac, dstMac, 0x0800);
  const tcp        = buildTCPHeader(srcPort, dstPort, seqNum, ackNum, tcpFlags, payload);
  const ip         = buildIPv4Header(srcIp, dstIp, 6, tcp.length + payload.length);

  return Buffer.concat([eth, ip, tcp, payload]);
}

function buildPacketHeader(frameLength, tsSec, tsUsec) {
  const buf = Buffer.alloc(16);
  writeUInt32LE(buf, 0, tsSec);
  writeUInt32LE(buf, 4, tsUsec);
  writeUInt32LE(buf, 8, frameLength);
  writeUInt32LE(buf, 12, frameLength);
  return buf;
}

// ─── PCAP Global header ──────────────────────────────────────────────────────

function buildGlobalHeader() {
  const buf = Buffer.alloc(24);
  writeUInt32LE(buf, 0, 0xa1b2c3d4);   // magic number
  writeUInt16LE(buf, 4, 2);             // major version
  writeUInt16LE(buf, 6, 4);             // minor version
  buf.writeInt32LE(0, 8);               // timezone offset
  writeUInt32LE(buf, 12, 0);            // timestamp accuracy
  writeUInt32LE(buf, 16, 65535);        // snaplen
  writeUInt32LE(buf, 20, 1);            // link type: Ethernet
  return buf;
}

// ─── Función principal exportada ─────────────────────────────────────────────

function generatePcap(outputPath) {
  const pieces = [];

  // Cabecera global
  pieces.push(buildGlobalHeader());

  // --- Paquete 1: SYN (conexión iniciada por 10.0.0.1:45231 → 10.0.0.2:8080) ---
  const syn = buildPacket('', 45231, 8080, 0x00000001, 0x00000000, 0x02);
  pieces.push(buildPacketHeader(syn.length, 1741222800, 0));
  pieces.push(syn);

  // --- Paquete 2: SYN-ACK (respuesta del servidor) ---
  const synack = buildPacket('', 8080, 45231, 0xdeadbeef, 0x00000002, 0x12);
  pieces.push(buildPacketHeader(synack.length, 1741222800, 120000));
  pieces.push(synack);

  // --- Paquete 3: ACK (handshake completado) ---
  const ack = buildPacket('', 45231, 8080, 0x00000002, 0xdeadbef0, 0x10);
  pieces.push(buildPacketHeader(ack.length, 1741222800, 240000));
  pieces.push(ack);

  // --- Paquete 4: HTTP GET simulado ---
  const httpGet = buildPacket(
    'GET /api/sync HTTP/1.1\r\nHost: 10.0.0.2:8080\r\nUser-Agent: RestauranteUdeM/1.0\r\nConnection: keep-alive\r\n\r\n',
    45231, 8080, 0x00000002, 0xdeadbef0, 0x18
  );
  pieces.push(buildPacketHeader(httpGet.length, 1741222800, 350000));
  pieces.push(httpGet);

  // --- Paquete 5: HTTP 200 OK simulado ---
  const http200 = buildPacket(
    'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{"status":"ok","nodes":3}',
    8080, 45231, 0xdeadbef0, 0x00000052, 0x18
  );
  pieces.push(buildPacketHeader(http200.length, 1741222800, 480000));
  pieces.push(http200);

  // --- Paquete 6: Otro GET de monitoreo ---
  const httpGet2 = buildPacket(
    'GET /metrics HTTP/1.1\r\nHost: 10.0.0.2:8080\r\nUser-Agent: RestauranteUdeM/1.0\r\n\r\n',
    45231, 8080, 0x00000052, 0xdeadbef0, 0x18
  );
  pieces.push(buildPacketHeader(httpGet2.length, 1741222801, 100000));
  pieces.push(httpGet2);

  // --- Paquete 7: El mensaje secreto de Tavo (texto plano, visible en Wireshark) ---
  const tavoBody =
    'Mensaje interno:\r\n\r\n' +
    'Tavo:\r\n' +
    'Necesito que mantengan esto discreto.\r\n' +
    'La ruta de mantenimiento sigue habilitada por ahora.\r\n\r\n' +
    'Ruta:\r\n' +
    '/kitchen/maintenance\r\n\r\n' +
    'Codigo de verificacion:\r\n' +
    'UDEM{tavo_no_deberia_usar_la_red_para_esto}\r\n';

  const tavoMessage =
    'POST /sync/msg HTTP/1.1\r\n' +
    'Host: 10.0.0.2:8080\r\n' +
    'Content-Type: text/plain\r\n' +
    'X-User: tavo\r\n' +
    `Content-Length: ${Buffer.byteLength(tavoBody, 'utf8')}\r\n\r\n` +
    tavoBody;

  const secret = buildPacket(tavoMessage, 45231, 8080, 0x000000a0, 0xdeadc000, 0x18);
  pieces.push(buildPacketHeader(secret.length, 1741222802, 50000));
  pieces.push(secret);

  // --- Paquete 8: ACK de cierre ---
  const ackClose = buildPacket('', 8080, 45231, 0xdeadc000, 0x000001f0, 0x10);
  pieces.push(buildPacketHeader(ackClose.length, 1741222802, 180000));
  pieces.push(ackClose);

  // --- Paquete 9: FIN (cierre de conexión) ---
  const fin = buildPacket('', 45231, 8080, 0x000001f0, 0xdeadc001, 0x11);
  pieces.push(buildPacketHeader(fin.length, 1741222802, 300000));
  pieces.push(fin);

  const pcapData = Buffer.concat(pieces);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, pcapData);
}

module.exports = { generatePcap };
