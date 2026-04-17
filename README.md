# 🔍 OSINTScope

Herramienta web de inteligencia de fuentes abiertas (OSINT) para investigación de dominios e IPs. Consulta automáticamente múltiples fuentes públicas y genera un reporte unificado con análisis de seguridad.


---

## ¿Qué hace?

Dado un dominio o IP, OSINTScope consulta en paralelo 6 fuentes de información:

| Fuente | Información |
|--------|-------------|
| **WHOIS** | Registrar, fecha de creación, vencimiento, país |
| **DNS** | Registros A, MX, NS, TXT |
| **VirusTotal** | Reputación, detecciones maliciosas, categorías |
| **Shodan** | IP resuelta, puertos abiertos, organización |
| **IPInfo** | Geolocalización, ISP, coordenadas |
| **SPF / DMARC** | Análisis interpretativo de configuración de email |
| **Have I Been Pwned** | Brechas de seguridad asociadas al dominio |

---

## ¿Para qué sirve?

- **Análisis de phishing** — verificar si un dominio sospechoso es malicioso
- **Reconocimiento en auditorías** — mapear infraestructura antes de una auditoría
- **SOC / Threat Intelligence** — investigar dominios e IPs en alertas de seguridad
- **OSINT general** — recolectar información pública de un objetivo

---

## Stack

- **Backend:** Python, Flask, Jinja2
- **Frontend:** HTML, CSS 
- **APIs:** VirusTotal, Shodan, IPInfo, Have I Been Pwned
- **Librerías:** python-whois, dnspython, requests, shodan

---

## Instalación

### 1. Clonar el repositorio
```bash
git clone https://github.com/LucasSerrano12/osintscope.git
cd osintscope
```

### 2. Crear entorno virtual
```bash
python -m venv venv
venv\Scripts\activate      # Windows
source venv/bin/activate   # Linux/Mac
```

### 3. Instalar dependencias
```bash
pip install -r requirements.txt
```

### 4. Configurar API keys

Abrí `app.py` y reemplazá las keys en las funciones correspondientes:

- **VirusTotal** (gratis) — https://www.virustotal.com
- **Shodan** (gratis) — https://shodan.io
- **IPInfo** (gratis, sin key necesaria)
- **Have I Been Pwned** (pago, opcional) — https://haveibeenpwned.com/API/Key

### 5. Correr la app
```bash
python app.py
```

Abrí el browser en `http://localhost:5000`

---

## Uso

1. Ingresá un dominio o IP en el campo de búsqueda
2. Hacé click en **Analizar**
3. La app consulta todas las fuentes y muestra el reporte

### Ejemplos de búsqueda
- `github.com` — dominio legítimo con infraestructura en Azure
- `facebook.com` — dominio con DNS propio
- `twitter.com` — dominio en Cloudflare

---
