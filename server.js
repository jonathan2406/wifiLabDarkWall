'use strict';

const express = require('express');
const path    = require('path');
const fs      = require('fs');

const { generatePcap } = require('./generatePcap');

const app  = express();
const PORT = 3000;

const PCAP_PATH  = path.join(__dirname, 'public', 'files', 'traffic_capture.pcap');
const VIEWS_DIR  = path.join(__dirname, 'views');
const SECRET_CODE = 'UDEM{tavo_no_deberia_usar_la_red_para_esto}';

// ─── Generar el PCAP al iniciar si no existe ──────────────────────────────────
if (!fs.existsSync(PCAP_PATH)) {
  generatePcap(PCAP_PATH);
  console.log('[+] Archivo PCAP generado en:', PCAP_PATH);
}

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: false }));

// ─── Helper: leer vista HTML ──────────────────────────────────────────────────
function readView(name) {
  return fs.readFileSync(path.join(VIEWS_DIR, name), 'utf8');
}

// ─── Rutas ────────────────────────────────────────────────────────────────────

// Inicio
app.get('/', (req, res) => {
  res.send(readView('index.html'));
});

// Estado del sistema
app.get('/status', (req, res) => {
  res.send(readView('status.html'));
});

// Documentación interna
app.get('/docs', (req, res) => {
  res.send(readView('docs.html'));
});

// Archivos de diagnóstico
app.get('/diagnostics', (req, res) => {
  res.send(readView('diagnostics.html'));
});

// Descarga del PCAP
app.get('/files/traffic_capture.pcap', (req, res) => {
  res.download(PCAP_PATH, 'traffic_capture.pcap');
});

// Ruta secreta - GET
app.get('/kitchen/maintenance', (req, res) => {
  res.send(readView('maintenance.html'));
});

// Ruta secreta - POST (validación del código)
app.post('/kitchen/maintenance', (req, res) => {
  const code = (req.body.code || '').trim();

  let html = readView('maintenance.html');

  if (code === SECRET_CODE) {
    html = html.replace(
      '<!-- RESULT_PLACEHOLDER -->',
      `<div class="alert alert-success">
        Acceso autorizado. Módulo de mantenimiento desbloqueado.
        <br/><br/>
        <span style="font-weight:400; font-size:12px;">Se han encontrado registros de comunicación interna asociados a este módulo.</span>
        <br/>
        <a href="/kitchen/messages" style="font-size:13px; font-weight:700; color:#1a4a7a; text-decoration:underline;">
          → Ver registros de comunicación interna
        </a>
      </div>`
    );
  } else if (code.length > 0) {
    html = html.replace(
      '<!-- RESULT_PLACEHOLDER -->',
      '<div class="alert alert-error">Código inválido.</div>'
    );
  }

  res.send(html);
});

// Mensajes internos (descubiertos tras desbloquear mantenimiento)
app.get('/kitchen/messages', (req, res) => {
  res.send(readView('messages.html'));
});

// ─── Arranque ─────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`[+] Sistema Interno Restaurante UdeM corriendo en http://0.0.0.0:${PORT}`);
});
