from flask import Flask, render_template, request
import whois
import dns.resolver
import requests
import shodan
import socket

app = Flask(__name__)

def obtener_whois(dominio):
    try:
        w = whois.whois(dominio)
        def limpiar_fecha(fecha):
            if isinstance(fecha, list):
                return str(fecha[0].strftime('%Y-%m-%d'))
            elif fecha:
                return str(fecha.strftime('%Y-%m-%d'))
            return 'N/A'
        return {
            'dominio': w.domain_name,
            'registrar': w.registrar,
            'creado': limpiar_fecha(w.creation_date),
            'vence': limpiar_fecha(w.expiration_date),
            'pais': w.country or 'N/A',
            'error': None
        }
    except Exception as e:
        return {'error': str(e)}

def obtener_dns(dominio):
    resultado = {}
    for tipo in ['A', 'MX', 'TXT', 'NS']:
        try:
            registros = dns.resolver.resolve(dominio, tipo)
            resultado[tipo] = [str(r) for r in registros]
        except:
            resultado[tipo] = []
    return resultado

def obtener_virustotal(dominio):
    API_KEY = "TU_KEY_VIRUSTOTAL_AQUI"
    url = f"https://www.virustotal.com/api/v3/domains/{dominio}"
    headers = {"x-apikey": API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code != 200:
            return {'error': f'Error {response.status_code} al consultar VirusTotal'}
        data = response.json()
        atributos = data['data']['attributes']
        stats = atributos['last_analysis_stats']
        total = sum(stats.values())
        return {
            'malicioso': stats.get('malicious', 0),
            'sospechoso': stats.get('suspicious', 0),
            'limpio': stats.get('undetected', 0),
            'total': total,
            'categorias': atributos.get('categories', {}),
            'reputacion': atributos.get('reputation', 0),
            'error': None
        }
    except Exception as e:
        return {'error': str(e)}

def obtener_shodan(dominio):
    API_KEY = "TU_KEY_SHODAN_AQUI"
    try:
        ip = socket.gethostbyname(dominio)
    except:
        ip = None
    try:
        api = shodan.Shodan(API_KEY)
        resultado = api.host(ip)
        servicios = []
        for item in resultado.get('data', []):
            servicios.append({
                'puerto': item.get('port'),
                'protocolo': item.get('transport', 'tcp'),
                'servicio': item.get('_shodan', {}).get('module', 'N/A'),
                'banner': item.get('data', '')[:100]
            })
        return {
            'ip': ip,
            'org': resultado.get('org', 'N/A'),
            'pais': resultado.get('country_name', 'N/A'),
            'ciudad': resultado.get('city', 'N/A'),
            'os': resultado.get('os', 'N/A'),
            'puertos': resultado.get('ports', []),
            'servicios': servicios,
            'error': None
        }
    except shodan.APIError as e:
        return {'error': str(e), 'ip': ip}
    except Exception as e:
        return {'error': str(e), 'ip': ip}

def obtener_ipinfo(dominio):
    try:
        ip = socket.gethostbyname(dominio)
        url = f"https://ipinfo.io/{ip}/json"
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return {'error': f'Error {response.status_code}', 'ip': ip}
        data = response.json()
        return {
            'ip': ip,
            'pais': data.get('country', 'N/A'),
            'ciudad': data.get('city', 'N/A'),
            'region': data.get('region', 'N/A'),
            'org': data.get('org', 'N/A'),
            'coordenadas': data.get('loc', 'N/A'),
            'hostname': data.get('hostname', 'N/A'),
            'timezone': data.get('timezone', 'N/A'),
            'error': None
        }
    except Exception as e:
        return {'error': str(e), 'ip': None}

def obtener_hibp(dominio):
    API_KEY = None
    if not API_KEY:
        return {
            'disponible': False,
            'mensaje': 'Have I Been Pwned requiere suscripción paga (USD 3.50/mes).',
            'link': 'https://haveibeenpwned.com/DomainSearch',
            'brechas': [],
            'error': None
        }
    url = f"https://haveibeenpwned.com/api/v3/breacheddomain/{dominio}"
    headers = {"hibp-api-key": API_KEY, "user-agent": "OSINTScope"}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 404:
            return {'disponible': True, 'brechas': [], 'total': 0, 'error': None}
        if response.status_code != 200:
            return {'error': f'Error {response.status_code}', 'disponible': False}
        data = response.json()
        brechas_unicas = set()
        for email, brechas in data.items():
            for brecha in brechas:
                brechas_unicas.add(brecha)
        return {
            'disponible': True,
            'brechas': list(brechas_unicas),
            'total_emails': len(data),
            'total_brechas': len(brechas_unicas),
            'error': None
        }
    except Exception as e:
        return {'error': str(e), 'disponible': False}

def analizar_spf_dmarc(dominio, registros_txt):
    # SPF
    spf_record = None
    for txt in registros_txt:
        if 'v=spf1' in txt:
            spf_record = txt
            break

    if not spf_record:
        spf = {
            'presente': False,
            'registro': None,
            'estado': 'danger',
            'mensaje': 'Sin SPF — el dominio es vulnerable a email spoofing'
        }
    elif '~all' in spf_record:
        spf = {
            'presente': True,
            'registro': spf_record,
            'estado': 'warn',
            'mensaje': 'SPF en modo permisivo (~all) — los emails falsos van a spam pero no se rechazan'
        }
    elif '-all' in spf_record:
        spf = {
            'presente': True,
            'registro': spf_record,
            'estado': 'ok',
            'mensaje': 'SPF en modo estricto (-all) — los emails no autorizados se rechazan'
        }
    else:
        spf = {
            'presente': True,
            'registro': spf_record,
            'estado': 'warn',
            'mensaje': 'SPF presente pero con configuración incompleta'
        }

    # DMARC
    dmarc_record = None
    try:
        registros = dns.resolver.resolve(f'_dmarc.{dominio}', 'TXT')
        for r in registros:
            txt = str(r)
            if 'v=DMARC1' in txt:
                dmarc_record = txt
                break
    except:
        pass

    if not dmarc_record:
        dmarc = {
            'presente': False,
            'registro': None,
            'estado': 'danger',
            'mensaje': 'Sin DMARC — no hay política definida para emails falsos'
        }
    elif 'p=reject' in dmarc_record and 'p=quarantine' not in dmarc_record:
        dmarc = {
            'presente': True,
            'registro': dmarc_record,
            'estado': 'ok',
            'mensaje': 'DMARC en modo estricto (reject) — emails no autorizados se rechazan'
        }
    elif 'p=quarantine' in dmarc_record:
        dmarc = {
            'presente': True,
            'registro': dmarc_record,
            'estado': 'warn',
            'mensaje': 'DMARC en modo cuarentena (quarantine) — emails falsos van a spam'
        }
    elif 'p=none' in dmarc_record:
        dmarc = {
            'presente': True,
            'registro': dmarc_record,
            'estado': 'warn',
            'mensaje': 'DMARC en modo monitoreo (none) — no se toma acción contra emails falsos'
        }
    else:
        dmarc = {
            'presente': True,
            'registro': dmarc_record,
            'estado': 'warn',
            'mensaje': 'DMARC presente pero con configuración incompleta'
        }

    return {'spf': spf, 'dmarc': dmarc}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/buscar', methods=['POST'])
def buscar():
    dominio = request.form.get('dominio', '').strip()
    if not dominio:
        return render_template('index.html', error="Ingresá un dominio.")
    datos_whois = obtener_whois(dominio)
    datos_dns = obtener_dns(dominio)
    datos_vt = obtener_virustotal(dominio)
    datos_shodan = obtener_shodan(dominio)
    datos_ipinfo = obtener_ipinfo(dominio)
    datos_hibp = obtener_hibp(dominio)
    datos_email_sec = analizar_spf_dmarc(dominio, datos_dns.get('TXT', []))
    return render_template('resultado.html',
                           dominio=dominio,
                           whois=datos_whois,
                           dns=datos_dns,
                           vt=datos_vt,
                           shodan=datos_shodan,
                           ipinfo=datos_ipinfo,
                           hibp=datos_hibp,
                           email_sec=datos_email_sec)

if __name__ == '__main__':
    app.run(debug=True)