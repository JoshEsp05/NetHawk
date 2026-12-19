"""
Nethawk - Explorador de red doméstica con análisis de seguridad impulsado por IA.

Detecta dispositivos en tu red local, los enriquece con fingerprinting pasivo
(hostlens), escanea puertos y vulnerabilidades con Nmap, y genera un informe
de seguridad en lenguaje natural usando modelos gratuitos de OpenRouter.

USO:
    1. Configura la variable de entorno OPENROUTER_API_KEY
    2. Ejecuta como administrador: python agente_red.py

ADVERTENCIA:
    Solo para uso en tu propia red doméstica. Escanear redes ajenas sin
    autorización por escrito puede ser ilegal.
"""

import ipaddress
import os
import socket
import time
import xml.etree.ElementTree as ET

import nmap
import psutil
import requests
from hostlens import identify
from scapy.all import ARP, Ether, conf, get_if_addr, get_if_list, srp


# ------------------------------------------------------------------
# CONFIGURACIÓN
# ------------------------------------------------------------------
# Cambia a False si quieres omitir el escaneo de vulnerabilidades con Nmap
# (es más rápido pero pierdes el análisis de seguridad)
HACER_ESCANEO_VULN = True

# Modelos gratuitos de OpenRouter. El orden importa: se prueban de arriba a abajo.
MODELOS_GRATUITOS = [
    "liquid/lfm-3-1.7b:free",
    "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
    "recursive/flint-v1.1:free",
    "google/gemma-4-31b-it:free",
]

# La API key se lee de una variable de entorno (NUNCA la escribas en el código)
API_KEY = os.environ.get("OPENROUTER_API_KEY")
if not API_KEY:
    raise RuntimeError(
        "Falta la variable de entorno OPENROUTER_API_KEY.\n"
        "Configúrala antes de ejecutar:\n"
        "  Windows CMD:  setx OPENROUTER_API_KEY \"sk-or-v1-tu-clave\"\n"
        "  PowerShell:   $env:OPENROUTER_API_KEY = \"sk-or-v1-tu-clave\"\n"
        "  Linux/macOS:  export OPENROUTER_API_KEY=\"sk-or-v1-tu-clave\"\n"
        "Obtén una clave gratuita en https://openrouter.ai/keys"
    )


# ------------------------------------------------------------------
# PASO 1: Detectar la interfaz de red correcta (ignorando APIPA)
# ------------------------------------------------------------------
def obtener_interfaz_y_rango():
    """
    Busca la interfaz de red activa con IP válida (no APIPA) y devuelve
    su nombre (formato Scapy) y el rango CIDR de la red.
    """
    print("🔎 Buscando la interfaz de red correcta...")
    interfaces_scapy = get_if_list()

    for interfaz, direcciones in psutil.net_if_addrs().items():
        for direccion in direcciones:
            if direccion.family != socket.AF_INET:
                continue

            ip = direccion.address
            mascara = direccion.netmask

            if ip.startswith("127."):
                continue

            if ip.startswith("169.254."):
                print(f"   ⏭️  Ignorando interfaz '{interfaz}' con IP APIPA: {ip}")
                continue

            red = ipaddress.IPv4Network(f"{ip}/{mascara}", strict=False)
            print(f"✅ Interfaz seleccionada: '{interfaz}' con IP {ip}")
            print(f"   Rango de red a escanear: {red}")

            interfaz_scapy = None
            for iface in interfaces_scapy:
                try:
                    if get_if_addr(iface) == ip:
                        interfaz_scapy = iface
                        break
                except Exception:
                    continue

            if interfaz_scapy:
                print(f"   Interfaz Scapy correspondiente: '{interfaz_scapy}'")
                return interfaz_scapy, str(red)

            print(f"   ⚠️ No se encontró coincidencia exacta en Scapy. Usando '{interfaz}'.")
            return interfaz, str(red)

    raise RuntimeError(
        "No se encontró ninguna interfaz de red válida (no APIPA). "
        "¿Estás conectado al Wi-Fi?"
    )


# ------------------------------------------------------------------
# PASO 2: Escanear la red con ARP
# ------------------------------------------------------------------
def escanear_red(ip_rango, interfaz):
    """
    Envía paquetes ARP a todo el rango y recoge las respuestas.
    Devuelve una lista de diccionarios con IP y MAC.
    """
    print(f"🔍 Escaneando la red {ip_rango} a través de la interfaz '{interfaz}'...")
    conf.iface = interfaz

    arp = ARP(pdst=ip_rango)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    paquete = ether / arp

    resultado, _ = srp(paquete, timeout=3, verbose=False, iface=interfaz)

    dispositivos = []
    for _, respuesta in resultado:
        dispositivos.append({
            "ip": respuesta.psrc,
            "mac": respuesta.hwsrc,
        })

    print(f"✅ Se encontraron {len(dispositivos)} dispositivos.")
    return dispositivos


# ------------------------------------------------------------------
# PASO 3: Enriquecer con hostlens (versión síncrona)
# ------------------------------------------------------------------
def enriquecer_con_hostlens(dispositivos_arp):
    """
    Usa hostlens para obtener un perfil detallado de cada dispositivo:
    fabricante, tipo, modelo, OS, servicios expuestos y nombre amigable.
    """
    print("🔬 Enriqueciendo dispositivos con hostlens...")
    perfiles = {}

    for d in dispositivos_arp:
        print(f"   🔬 Analizando {d['ip']} con hostlens...")
        try:
            perfil = identify(d["ip"])  # síncrono

            servicios_texto = []
            for s in (perfil.services or []):
                nombre = (
                    getattr(s, "name", None)
                    or getattr(s, "service_type", None)
                    or "servicio"
                )
                proto = getattr(s, "protocol", "?")
                puerto = getattr(s, "port", "?")
                servicios_texto.append(f"{nombre} ({proto}/{puerto})")

            perfiles[d["ip"]] = {
                "fabricante": getattr(perfil, "manufacturer", None) or "Desconocido",
                "tipo_dispositivo": getattr(perfil, "device_type", None),
                "modelo": getattr(perfil, "model", None),
                "sistema_operativo": getattr(perfil, "os", None),
                "servicios": servicios_texto,
                "confianza": getattr(perfil, "confidence", None),
                "nombre_amigable": getattr(perfil, "best_name", None),
            }
        except Exception as e:
            print(f"   ⚠️ No se pudo enriquecer {d['ip']}: {e}")
            perfiles[d["ip"]] = {}

    for d in dispositivos_arp:
        d.update(perfiles.get(d["ip"], {}))
    return dispositivos_arp


# ------------------------------------------------------------------
# PASO 3.5: Escaneo de vulnerabilidades con Nmap
# ------------------------------------------------------------------
def escanear_vulnerabilidades(ip):
    """
    Ejecuta Nmap con detección de versiones y scripts NSE de vulnerabilidad.
    Devuelve un diccionario con puertos abiertos y hallazgos de seguridad.
    """
    resultado = {
        "puertos": [],
        "vulnerabilidades": [],
        "error": None,
    }

    try:
        nm = nmap.PortScanner()
        # -sV: detección de versión de servicios
        # --script vuln: scripts NSE de vulnerabilidad (no intrusivos)
        # -T4: timing agresivo pero no máximo
        # --host-timeout 300s: no más de 5 minutos por host
        nm.scan(hosts=ip, arguments="-sV --script vuln -T4 --host-timeout 300s")

        if ip not in nm.all_hosts():
            resultado["error"] = "El host no respondió al escaneo Nmap"
            return resultado

        # Extraer puertos abiertos
        for proto in nm[ip].all_protocols():
            for puerto in nm[ip][proto].keys():
                servicio = nm[ip][proto][puerto]
                if servicio.get("state") == "open":
                    resultado["puertos"].append({
                        "puerto": puerto,
                        "protocolo": proto,
                        "servicio": servicio.get("name", ""),
                        "producto": servicio.get("product", ""),
                        "version": servicio.get("version", ""),
                        "extrainfo": servicio.get("extrainfo", ""),
                    })

        # Parsear la salida XML para extraer hallazgos de scripts NSE
        try:
            xml_output = nm.get_nmap_last_output()
            root = ET.fromstring(xml_output)
            for host in root.findall("host"):
                for port in host.findall("ports/port"):
                    port_id = port.get("portid")
                    for script in port.findall("script"):
                        script_id = script.get("id", "")
                        output = script.get("output") or ""
                        if (
                            "vuln" in script_id.lower()
                            or "cve" in output.lower()
                            or "vulnerab" in output.lower()
                        ):
                            resultado["vulnerabilidades"].append({
                                "puerto": port_id,
                                "script": script_id,
                                "salida": output[:500],
                            })
        except Exception as e:
            resultado["error_parseo"] = str(e)

    except nmap.PortScannerError as e:
        resultado["error"] = (
            f"Error de Nmap: {e}. ¿Está Nmap instalado y en el PATH?"
        )
    except Exception as e:
        resultado["error"] = str(e)

    return resultado


def analizar_seguridad_nmap(dispositivos):
    """
    Ejecuta el escaneo de vulnerabilidades con Nmap sobre cada dispositivo
    y añade los resultados al diccionario del dispositivo.
    """
    print("🛡️  Ejecutando escaneo de vulnerabilidades con Nmap...")
    print("   (puede tardar varios minutos por dispositivo; ten paciencia)")

    for d in dispositivos:
        print(f"   🔎 Escaneando {d['ip']} con Nmap...")
        d["nmap"] = escanear_vulnerabilidades(d["ip"])

        if d["nmap"].get("error"):
            print(f"      ⚠️ {d['nmap']['error']}")
        else:
            n_puertos = len(d["nmap"].get("puertos", []))
            n_vulns = len(d["nmap"].get("vulnerabilidades", []))
            print(
                f"      ✅ {n_puertos} puertos abiertos, "
                f"{n_vulns} hallazgos de seguridad"
            )

    return dispositivos


# ------------------------------------------------------------------
# PASO 4: El agente de IA analiza los resultados (informe de seguridad)
# ------------------------------------------------------------------
def analizar_con_ia(dispositivos):
    """
    Construye un prompt con toda la evidencia recopilada y lo envía a un
    modelo gratuito de OpenRouter. Rota entre modelos si alguno falla.
    """
    lineas = []
    for d in dispositivos:
        servicios = ", ".join(d.get("servicios") or []) or "ninguno detectado"

        nmap_data = d.get("nmap", {})
        puertos = nmap_data.get("puertos", [])
        vulnerabilidades = nmap_data.get("vulnerabilidades", [])

        if puertos:
            puertos_texto = "\n".join([
                f"      • {p['puerto']}/{p['protocolo']}: "
                f"{p['servicio'] or 'desconocido'} "
                f"{p.get('producto', '')} {p.get('version', '')}".rstrip()
                for p in puertos
            ])
        else:
            puertos_texto = "      (ninguno abierto)"

        if vulnerabilidades:
            vulns_texto = "\n".join([
                f"      • [{v['script']}] Puerto {v['puerto']}: {v['salida'][:200]}"
                for v in vulnerabilidades
            ])
        else:
            vulns_texto = "      (ninguna detectada)"

        lineas.append(
            f"- IP: {d.get('ip')}\n"
            f"  MAC: {d.get('mac')}\n"
            f"  Fabricante: {d.get('fabricante', 'Desconocido')}\n"
            f"  Tipo detectado (hostlens): {d.get('tipo_dispositivo') or 'N/A'}\n"
            f"  Modelo: {d.get('modelo') or 'N/A'}\n"
            f"  Sistema operativo: {d.get('sistema_operativo') or 'N/A'}\n"
            f"  Nombre amigable: {d.get('nombre_amigable') or 'N/A'}\n"
            f"  Servicios expuestos (hostlens): {servicios}\n"
            f"  Puertos abiertos (Nmap):\n{puertos_texto}\n"
            f"  Posibles vulnerabilidades (Nmap NSE):\n{vulns_texto}"
        )
    texto_dispositivos = "\n\n".join(lineas)

    instruccion = f"""
    Eres un analista de ciberseguridad experto en redes domésticas. He escaneado mi red
    Wi-Fi local y he enriquecido cada dispositivo con información de ARP, mDNS, SSDP,
    UPnP, hostlens y Nmap. Estos son los datos:

    {texto_dispositivos}

    Tu tarea es generar un informe de SEGURIDAD útil y accionable. Para cada dispositivo:
    1. Determina qué tipo de dispositivo es con la mayor precisión posible
       (ej: "Router Tenda", "Smart TV Samsung", "Impresora HP LaserJet", "Android TV",
       "iPhone", "Portátil Windows", "Cámara IP", "Chromecast", etc.).
    2. Evalúa su postura de seguridad:
       - Puertos y servicios abiertos innecesarios (Telnet 23, FTP 21, SMB 445 expuesto, etc.)
       - Versiones de software desactualizadas o con CVEs conocidos
       - Configuraciones inseguras (HTTP sin cifrar, credenciales por defecto, UPnP expuesto)
       - Dispositivos sin identificar que podrían ser intrusos
    3. Preséntame la información en una tabla clara con estas columnas:
       IP | Fabricante | Tipo/Modelo | Puertos abiertos | Riesgo (Bajo/Medio/Alto) | Notas de seguridad
    4. Al final, añade una sección "Recomendaciones" con acciones concretas ordenadas por prioridad:
       - Qué actualizar, qué puerto cerrar, qué contraseña cambiar
       - Qué dispositivo vigilar más de cerca
    5. Si detectas algo crítico (ej: Telnet abierto, CVEs graves, dispositivo desconocido),
       destácalo en una sección "⚠️ ALERTAS CRÍTICAS" al principio del informe.

    IMPORTANTE: presenta los hallazgos como "posibles" o "probables", no como certezas.
    Los scripts NSE y las consultas a CVE por versión son heurísticos y pueden dar falsos positivos.
    """

    print("🧠 El agente de IA está analizando los dispositivos...")

    for modelo in MODELOS_GRATUITOS:
        print(f"   ⏳ Probando con: {modelo}")
        for intento in range(2):
            try:
                respuesta = requests.post(
                    "https://openrouter.ai/api/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {API_KEY}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://localhost",
                        "X-OpenRouter-Title": "Nethawk",
                    },
                    json={
                        "model": modelo,
                        "messages": [{"role": "user", "content": instruccion}],
                    },
                    timeout=60,
                )

                if respuesta.status_code == 200:
                    datos = respuesta.json()
                    return datos["choices"][0]["message"]["content"]

                elif respuesta.status_code == 429:
                    print(
                        "      ⚠️ 429 (límite del proveedor). "
                        "Reintentando en unos segundos..."
                    )
                    time.sleep(5 * (intento + 1))
                    continue

                else:
                    print(
                        f"      ⚠️ Error {respuesta.status_code}. "
                        "Pasando al siguiente modelo..."
                    )
                    break

            except requests.exceptions.Timeout:
                print("      ⚠️ Timeout. Pasando al siguiente modelo...")
                break

    return "No se pudo obtener el análisis de la IA después de intentar varios modelos."


# ------------------------------------------------------------------
# FLUJO PRINCIPAL
# ------------------------------------------------------------------
if __name__ == "__main__":
    try:
        interfaz, rango = obtener_interfaz_y_rango()
        dispositivos = escanear_red(rango, interfaz)

        if not dispositivos:
            print(
                "No se encontraron dispositivos. "
                "Asegúrate de estar conectado a tu Wi-Fi doméstica."
            )
        else:
            # 3. Enriquecimiento con hostlens
            dispositivos = enriquecer_con_hostlens(dispositivos)

            # 3.5. Escaneo de vulnerabilidades con Nmap (opcional)
            if HACER_ESCANEO_VULN:
                dispositivos = analizar_seguridad_nmap(dispositivos)

            # 4. Análisis con IA
            analisis = analizar_con_ia(dispositivos)

            # 5. Mostrar resultado final
            print("\n" + "=" * 60)
            print("🤖 INFORME DE SEGURIDAD DE NETHAWK")
            print("=" * 60)
            print(analisis)

    except Exception as e:
        print(f"❌ Ocurrió un error: {e}")
        print(
            "Consejo: Asegúrate de tener permisos de administrador "
            "y de estar conectado a una red Wi-Fi."
        )