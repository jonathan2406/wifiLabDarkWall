# Writeup — Lab WiFi Darjual

**Nombre del lab:** Red interna del Restaurante UdeM  
**Dificultad:** Básica  
**Flag:** `UDEM{tavo_no_deberia_usar_la_red_para_esto}`

---

## Fase 1 — Acceso a la red WiFi

El laboratorio comienza con la red WiFi comprometida (esa parte ya fue resuelta previamente). Una vez conectados a la red interna, el objetivo es descubrir qué servicios están corriendo.

---

## Fase 2 — Reconocimiento de hosts

Con acceso a la red interna, lo primero es descubrir hosts activos. Se asume que la red tiene rango `10.0.0.0/24`:

```bash
nmap -sn 10.0.0.0/24
```

Esto revela al menos un host activo, por ejemplo `10.0.0.1`.

---

## Fase 3 — Escaneo de puertos

Se escanean los puertos abiertos del host descubierto:

```bash
nmap -sV -p- 10.0.0.1
```

Resultado relevante:

```
3000/tcp  open  http   Node.js Express framework
```

---

## Fase 4 — Exploración de la aplicación web

Se abre el navegador y se navega a `http://10.0.0.1:3000`.

Se encuentra un panel administrativo interno del restaurante de la UdeM. La interfaz tiene aspecto de herramienta interna real.

**Páginas disponibles en el menú:**
- `/status` — Estado de los sistemas internos
- `/docs` — Documentación interna
- `/diagnostics` — Archivos de diagnóstico

Al explorar `/docs` se encuentra la primera pista relevante:

> *"Nota: El administrador del restaurante (Tavo) solicitó mantener habilitado el registro de tráfico durante esta semana para revisar problemas en la red."*

Esto sugiere que hay capturas de tráfico almacenadas.

Al visitar `/diagnostics` se encuentra un archivo descargable:

```
traffic_capture.pcap
```

Con la descripción: *"Captura de tráfico generada durante pruebas internas de red solicitadas por el administrador del restaurante."*

---

## Fase 5 — Descarga del PCAP

```bash
wget http://10.0.0.1:3000/files/traffic_capture.pcap
```

O directamente desde el navegador haciendo clic en el botón de descarga.

---

## Fase 6 — Análisis con Wireshark

Se abre el archivo en Wireshark:

```bash
wireshark traffic_capture.pcap
```

Se aplica el filtro para ver solo tráfico TCP:

```
tcp
```

Se identifican 9 paquetes. Los primeros son el handshake TCP (SYN, SYN-ACK, ACK) y tráfico HTTP de monitoreo normal. El paquete 7 es distinto: tiene un payload de tamaño mayor.

Se hace clic derecho sobre el paquete 7 → **Follow → TCP Stream**.

En el stream se lee el siguiente contenido en texto plano:

```
POST /sync/msg HTTP/1.1
Host: 10.0.0.2:8080
Content-Type: text/plain
X-User: tavo

Mensaje interno:

Tavo:
Necesito que mantengan esto discreto.
La ruta de mantenimiento sigue habilitada por ahora.

Ruta:
/kitchen/maintenance

Codigo de verificacion:
UDEM{tavo_no_deberia_usar_la_red_para_esto}
```

Se obtienen dos datos críticos:
1. La ruta oculta: `/kitchen/maintenance`
2. El código de verificación (la flag): `UDEM{tavo_no_deberia_usar_la_red_para_esto}`

---

## Fase 7 — Acceso a la ruta secreta

Se navega a:

```
http://10.0.0.1:3000/kitchen/maintenance
```

Esta ruta no aparece en el menú de navegación. Se encuentra un formulario pidiendo el **Código de verificación**.

Se introduce el código encontrado en el PCAP:

```
UDEM{tavo_no_deberia_usar_la_red_para_esto}
```

El sistema responde:

```
Acceso autorizado. Módulo de mantenimiento desbloqueado.
```

---

## Flag

```
UDEM{tavo_no_deberia_usar_la_red_para_esto}
```

---

## Lecciones aprendidas

| Técnica | Herramienta | Qué se practicó |
|---|---|---|
| Reconocimiento de hosts | `nmap -sn` | Host discovery en red interna |
| Escaneo de puertos | `nmap -sV` | Identificar servicios expuestos |
| Exploración web | Navegador | Reconocimiento manual de aplicaciones |
| Análisis de tráfico | Wireshark | Lectura de payloads TCP en texto claro |
| Exfiltración de datos | — | Por qué no se deben enviar datos sensibles sin cifrar |

El caso de Tavo ilustra una situación real: **credenciales y rutas internas transmitidas en texto plano sobre la red**, interceptables por cualquier persona con acceso a la misma.
