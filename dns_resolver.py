#!/usr/bin/env python3
"""
DNS Resolver e IP Lookup Tool - GUI Edition
Autor: Pedro Antônio Heinrich
Descrição: Interface gráfica para obter informações de IP, localização e dados de rede
Versão: 3.0.0 GUI
"""

from __future__ import annotations

import json
import logging
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Optional, Callable
from urllib.parse import urlparse
import webbrowser

import customtkinter as ctk
from tkinter import filedialog, messagebox
import tkinter as tk

import dns.resolver
import ipaddress
import requests
import whois

# Tenta importar OpenSSL (opcional)
try:
    import OpenSSL
    HAS_OPENSSL = True
except ImportError:
    HAS_OPENSSL = False

# ═══════════════════════════════════════════════════════════════
# 🔧 CONFIGURAÇÕES E CONSTANTES
# ═══════════════════════════════════════════════════════════════

# Configuração de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

# Configurações do tema
COLORS = {
    "primary": "#1E88E5",
    "primary_hover": "#1565C0",
    "secondary": "#00C853",
    "secondary_hover": "#00A843",
    "danger": "#E53935",
    "warning": "#FFA726",
    "success": "#66BB6A",
    "dark_bg": "#1A1A2E",
    "dark_fg": "#16213E",
    "dark_card": "#0F3460",
    "light_bg": "#F5F5F5",
    "light_fg": "#FFFFFF",
    "light_card": "#E8E8E8",
    "text_primary": "#FFFFFF",
    "text_secondary": "#B0B0B0",
    "text_dark": "#1A1A1A",
}


class DNSRecordType(Enum):
    """Tipos de registros DNS suportados"""
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    MX = "MX"
    TXT = "TXT"
    NS = "NS"
    SOA = "SOA"
    PTR = "PTR"


@dataclass
class Config:
    """Configurações centralizadas da aplicação"""
    TIMEOUT: int = 5
    MAX_WORKERS: int = 10
    PORT_SCAN_TIMEOUT: float = 1.0
    REQUEST_DELAY: float = 0.5
    
    USER_AGENT: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
    
    DNS_SERVERS: tuple[str, ...] = (
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "208.67.222.222",
    )
    
    COMMON_PORTS: tuple[int, ...] = (
        21, 22, 23, 25, 53, 80, 110, 143,
        443, 465, 587, 993, 995, 3306, 3389, 8080, 8443
    )
    
    GEOIP_SERVICES: tuple[str, ...] = (
        "http://ip-api.com/json/{ip}",
        "https://ipinfo.io/{ip}/json",
    )


# ═══════════════════════════════════════════════════════════════
# 📦 DATACLASSES
# ═══════════════════════════════════════════════════════════════

@dataclass
class GeoLocation:
    """Dados de geolocalização"""
    ip: str
    country: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    isp: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    error: Optional[str] = None


@dataclass
class DNSResult:
    """Resultado de consulta DNS"""
    domain: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    mx_records: list[dict] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    dns_server: Optional[str] = None
    error: Optional[str] = None
    
    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FullScanResult:
    """Resultado completo de scan"""
    dns_result: DNSResult
    whois_info: Optional[dict] = None
    geolocation: Optional[GeoLocation] = None
    open_ports: list[int] = field(default_factory=list)
    reverse_dns: Optional[str] = None
    ssl_info: Optional[dict] = None
    
    def to_dict(self) -> dict:
        return {
            "dns": self.dns_result.to_dict(),
            "whois": self.whois_info,
            "geolocation": asdict(self.geolocation) if self.geolocation else None,
            "open_ports": self.open_ports,
            "reverse_dns": self.reverse_dns,
            "ssl": self.ssl_info
        }


# ═══════════════════════════════════════════════════════════════
# 🔧 CLASSE DNS RESOLVER
# ═══════════════════════════════════════════════════════════════

class DNSResolver:
    """Resolvedor DNS avançado"""
    
    def __init__(self, config: Optional[Config] = None) -> None:
        self.config = config or Config()
        self._session: Optional[requests.Session] = None
        self._cancel_flag = False
    
    @property
    def session(self) -> requests.Session:
        if self._session is None:
            self._session = requests.Session()
            self._session.headers.update({
                "User-Agent": self.config.USER_AGENT,
                "Accept": "application/json",
            })
        return self._session
    
    def cancel(self) -> None:
        """Cancela operação em andamento"""
        self._cancel_flag = True
    
    def reset_cancel(self) -> None:
        """Reseta flag de cancelamento"""
        self._cancel_flag = False
    
    def close(self) -> None:
        if self._session:
            self._session.close()
            self._session = None
    
    @staticmethod
    def clean_domain(domain: str) -> str:
        domain = domain.strip().lower()
        if domain.startswith(("http://", "https://")):
            parsed = urlparse(domain)
            domain = parsed.netloc or parsed.path
        domain = domain.split("/")[0].split("?")[0].split("#")[0]
        if domain.startswith("www."):
            domain = domain[4:]
        if ":" in domain:
            domain = domain.split(":")[0]
        return domain
    
    @staticmethod
    def is_valid_ip(ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False
    
    def resolve_all_ips(self, domain: str) -> DNSResult:
        result = DNSResult(domain=domain)
        try:
            addr_info = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            seen_ips: set[str] = set()
            for info in addr_info:
                ip = info[4][0]
                if ip in seen_ips:
                    continue
                seen_ips.add(ip)
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if isinstance(ip_obj, ipaddress.IPv4Address):
                        result.ipv4.append(ip)
                    elif isinstance(ip_obj, ipaddress.IPv6Address):
                        result.ipv6.append(ip)
                except ValueError:
                    continue
        except socket.gaierror:
            result.error = "Domínio não encontrado"
        except Exception as e:
            result.error = str(e)
        return result
    
    def resolve_with_dns_server(self, domain: str, dns_server: str = "8.8.8.8") -> DNSResult:
        result = DNSResult(domain=domain, dns_server=dns_server)
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [dns_server]
            resolver.timeout = self.config.TIMEOUT
            resolver.lifetime = self.config.TIMEOUT
            
            record_mapping = {
                DNSRecordType.A: ("a_records", lambda r: str(r)),
                DNSRecordType.AAAA: ("aaaa_records", lambda r: str(r)),
                DNSRecordType.CNAME: ("cname_records", lambda r: str(r)),
                DNSRecordType.NS: ("ns_records", lambda r: str(r)),
                DNSRecordType.TXT: ("txt_records", lambda r: str(r)),
            }
            
            for record_type, (attr_name, parser) in record_mapping.items():
                if self._cancel_flag:
                    break
                records = self._query_dns_record(resolver, domain, record_type.value, parser)
                setattr(result, attr_name, records)
            
            result.mx_records = self._query_mx_records(resolver, domain)
            result.ipv4 = result.a_records.copy()
            result.ipv6 = result.aaaa_records.copy()
        except Exception as e:
            result.error = str(e)
        return result
    
    def _query_dns_record(self, resolver, domain: str, record_type: str, parser) -> list:
        records = []
        try:
            answers = resolver.resolve(domain, record_type)
            records = [parser(rdata) for rdata in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, 
                dns.resolver.Timeout, dns.resolver.NoNameservers):
            pass
        except Exception:
            pass
        return records
    
    def _query_mx_records(self, resolver, domain: str) -> list[dict]:
        records = []
        try:
            answers = resolver.resolve(domain, "MX")
            for rdata in answers:
                records.append({
                    "priority": rdata.preference,
                    "server": str(rdata.exchange).rstrip(".")
                })
            records.sort(key=lambda x: x["priority"])
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.Timeout, dns.resolver.NoNameservers):
            pass
        return records
    
    @lru_cache(maxsize=100)
    def get_geolocation(self, ip: str) -> GeoLocation:
        if not self.is_valid_ip(ip) or self.is_private_ip(ip):
            return GeoLocation(ip=ip, error="IP privado ou inválido")
        
        for service_template in self.config.GEOIP_SERVICES:
            if self._cancel_flag:
                break
            try:
                url = service_template.format(ip=ip)
                response = self.session.get(url, timeout=self.config.TIMEOUT)
                if response.status_code != 200:
                    continue
                data = response.json()
                return self._parse_geolocation_response(ip, url, data)
            except Exception:
                continue
        return GeoLocation(ip=ip, error="Serviços de geolocalização indisponíveis")
    
    def _parse_geolocation_response(self, ip: str, url: str, data: dict) -> GeoLocation:
        if "ip-api.com" in url:
            return GeoLocation(
                ip=ip,
                country=data.get("country"),
                region=data.get("regionName"),
                city=data.get("city"),
                isp=data.get("isp"),
                latitude=data.get("lat"),
                longitude=data.get("lon")
            )
        elif "ipinfo.io" in url:
            loc = data.get("loc", ",").split(",")
            return GeoLocation(
                ip=ip,
                country=data.get("country"),
                region=data.get("region"),
                city=data.get("city"),
                isp=data.get("org"),
                latitude=float(loc[0]) if len(loc) > 0 and loc[0] else None,
                longitude=float(loc[1]) if len(loc) > 1 and loc[1] else None
            )
        return GeoLocation(ip=ip, error="Formato não reconhecido")
    
    def get_whois(self, domain: str) -> dict:
        try:
            w = whois.whois(domain)
            return {
                "domain_name": self._normalize_whois_field(w.domain_name),
                "registrar": w.registrar,
                "whois_server": w.whois_server,
                "creation_date": self._format_date(w.creation_date),
                "expiration_date": self._format_date(w.expiration_date),
                "updated_date": self._format_date(w.updated_date),
                "name_servers": self._normalize_whois_field(w.name_servers),
                "status": self._normalize_whois_field(w.status),
                "emails": self._normalize_whois_field(w.emails),
                "organization": w.org,
                "country": w.country,
            }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def _normalize_whois_field(value):
        if value is None:
            return None
        if isinstance(value, list):
            return [str(v).lower() if isinstance(v, str) else str(v) for v in value]
        return str(value)
    
    @staticmethod
    def _format_date(date_value):
        if date_value is None:
            return None
        if isinstance(date_value, list):
            date_value = date_value[0]
        if isinstance(date_value, datetime):
            return date_value.isoformat()
        return str(date_value)
    
    def scan_ports(self, ip: str, ports: Optional[tuple[int, ...]] = None,
                   progress_callback: Optional[Callable] = None) -> list[int]:
        if ports is None:
            ports = self.config.COMMON_PORTS
        
        open_ports: list[int] = []
        total = len(ports)
        
        def check_port(port: int) -> Optional[int]:
            if self._cancel_flag:
                return None
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(self.config.PORT_SCAN_TIMEOUT)
                    if sock.connect_ex((ip, port)) == 0:
                        return port
            except (socket.error, OSError):
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=self.config.MAX_WORKERS) as executor:
            futures = {executor.submit(check_port, port): port for port in ports}
            for i, future in enumerate(as_completed(futures)):
                if self._cancel_flag:
                    break
                result = future.result()
                if result is not None:
                    open_ports.append(result)
                if progress_callback:
                    progress_callback((i + 1) / total)
        
        return sorted(open_ports)
    
    def reverse_dns(self, ip: str) -> Optional[str]:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror):
            return None
        except Exception:
            return None
    
    def get_ssl_info(self, domain: str, port: int = 443) -> dict:
        if not HAS_OPENSSL:
            return {"error": "OpenSSL não instalado"}
        try:
            cert_pem = ssl.get_server_certificate((domain, port), timeout=self.config.TIMEOUT)
            x509 = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, cert_pem)
            subject = {k.decode(): v.decode() for k, v in x509.get_subject().get_components()}
            issuer = {k.decode(): v.decode() for k, v in x509.get_issuer().get_components()}
            return {
                "subject": subject,
                "issuer": issuer,
                "common_name": subject.get("CN"),
                "organization": subject.get("O"),
                "serial_number": format(x509.get_serial_number(), "x"),
                "version": x509.get_version() + 1,
                "not_before": x509.get_notBefore().decode(),
                "not_after": x509.get_notAfter().decode(),
                "has_expired": x509.has_expired(),
                "signature_algorithm": x509.get_signature_algorithm().decode(),
                "valid": not x509.has_expired()
            }
        except Exception as e:
            return {"error": str(e)}
    
    def full_scan(self, domain: str, include_ports: bool = True,
                  include_ssl: bool = True,
                  progress_callback: Optional[Callable] = None,
                  status_callback: Optional[Callable] = None) -> FullScanResult:
        
        self.reset_cancel()
        steps = 5 if include_ports else 4
        current_step = 0
        
        def update_progress(step_progress: float = 1.0):
            nonlocal current_step
            if progress_callback:
                progress = (current_step + step_progress) / steps
                progress_callback(min(progress, 1.0))
        
        def update_status(msg: str):
            if status_callback:
                status_callback(msg)
        
        # DNS
        update_status("🔍 Resolvendo DNS...")
        dns_result = self.resolve_with_dns_server(domain)
        current_step += 1
        update_progress()
        
        if self._cancel_flag:
            return FullScanResult(dns_result=dns_result)
        
        result = FullScanResult(dns_result=dns_result)
        
        # WHOIS
        update_status("📋 Consultando WHOIS...")
        result.whois_info = self.get_whois(domain)
        current_step += 1
        update_progress()
        
        if self._cancel_flag:
            return result
        
        # Geolocalização e Reverse DNS
        if dns_result.ipv4:
            primary_ip = dns_result.ipv4[0]
            
            update_status("🌍 Obtendo geolocalização...")
            result.geolocation = self.get_geolocation(primary_ip)
            current_step += 1
            update_progress()
            
            if self._cancel_flag:
                return result
            
            result.reverse_dns = self.reverse_dns(primary_ip)
            
            # Portas
            if include_ports:
                update_status("🔌 Escaneando portas...")
                result.open_ports = self.scan_ports(
                    primary_ip,
                    progress_callback=lambda p: update_progress(p)
                )
                current_step += 1
        
        if self._cancel_flag:
            return result
        
        # SSL
        if include_ssl:
            update_status("🔒 Verificando SSL...")
            result.ssl_info = self.get_ssl_info(domain)
            current_step += 1
            update_progress()
        
        update_status("✅ Scan completo!")
        update_progress(1.0)
        
        return result


# ═══════════════════════════════════════════════════════════════
# 🎨 INTERFACE GRÁFICA - COMPONENTES
# ═══════════════════════════════════════════════════════════════

class ResultCard(ctk.CTkFrame):
    """Card para exibir resultados"""
    
    def __init__(self, master, title: str, icon: str = "📋", **kwargs):
        super().__init__(master, **kwargs)
        
        self.configure(corner_radius=15, fg_color=("gray85", "gray17"))
        
        # Header
        self.header = ctk.CTkFrame(self, fg_color="transparent")
        self.header.pack(fill="x", padx=15, pady=(15, 5))
        
        self.icon_label = ctk.CTkLabel(
            self.header, 
            text=icon, 
            font=ctk.CTkFont(size=20)
        )
        self.icon_label.pack(side="left")
        
        self.title_label = ctk.CTkLabel(
            self.header,
            text=title,
            font=ctk.CTkFont(size=16, weight="bold")
        )
        self.title_label.pack(side="left", padx=10)
        
        # Content
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.pack(fill="both", expand=True, padx=15, pady=(5, 15))
    
    def add_row(self, label: str, value: str, value_color: str = None):
        """Adiciona uma linha de dados"""
        row = ctk.CTkFrame(self.content, fg_color="transparent")
        row.pack(fill="x", pady=2)
        
        label_widget = ctk.CTkLabel(
            row,
            text=f"{label}:",
            font=ctk.CTkFont(size=13),
            text_color=("gray40", "gray60"),
            anchor="w",
            width=120
        )
        label_widget.pack(side="left")
        
        value_widget = ctk.CTkLabel(
            row,
            text=str(value) if value else "N/A",
            font=ctk.CTkFont(size=13),
            text_color=value_color if value_color else ("gray10", "gray90"),
            anchor="w"
        )
        value_widget.pack(side="left", fill="x", expand=True)
    
    def add_list(self, items: list, bullet: str = "•"):
        """Adiciona uma lista de itens"""
        for item in items:
            item_label = ctk.CTkLabel(
                self.content,
                text=f"  {bullet} {item}",
                font=ctk.CTkFont(size=13),
                anchor="w"
            )
            item_label.pack(fill="x", pady=1)
    
    def clear(self):
        """Limpa o conteúdo"""
        for widget in self.content.winfo_children():
            widget.destroy()


class StatusBar(ctk.CTkFrame):
    """Barra de status com progresso"""
    
    def __init__(self, master, **kwargs):
        super().__init__(master, height=40, **kwargs)
        
        self.configure(fg_color=("gray90", "gray13"))
        
        self.status_label = ctk.CTkLabel(
            self,
            text="Pronto",
            font=ctk.CTkFont(size=12),
            anchor="w"
        )
        self.status_label.pack(side="left", padx=15)
        
        self.progress = ctk.CTkProgressBar(self, width=200, height=8)
        self.progress.pack(side="right", padx=15)
        self.progress.set(0)
    
    def set_status(self, text: str):
        self.status_label.configure(text=text)
    
    def set_progress(self, value: float):
        self.progress.set(value)
    
    def reset(self):
        self.set_status("Pronto")
        self.set_progress(0)


# ═══════════════════════════════════════════════════════════════
# 🎨 INTERFACE GRÁFICA - PÁGINAS
# ═══════════════════════════════════════════════════════════════

class HomePage(ctk.CTkFrame):
    """Página inicial com scan rápido"""
    
    def __init__(self, master, app: "DNSResolverApp"):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.setup_ui()
    
    def setup_ui(self):
        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", pady=(0, 30))
        
        title = ctk.CTkLabel(
            header,
            text="🔍 DNS Resolver",
            font=ctk.CTkFont(size=32, weight="bold")
        )
        title.pack()
        
        subtitle = ctk.CTkLabel(
            header,
            text="Obtenha informações detalhadas sobre qualquer domínio",
            font=ctk.CTkFont(size=14),
            text_color=("gray40", "gray60")
        )
        subtitle.pack(pady=(5, 0))
        
        # Input Section
        input_frame = ctk.CTkFrame(self, fg_color=("gray85", "gray17"), corner_radius=15)
        input_frame.pack(fill="x", pady=20, padx=20)
        
        input_inner = ctk.CTkFrame(input_frame, fg_color="transparent")
        input_inner.pack(fill="x", padx=20, pady=20)
        
        self.domain_entry = ctk.CTkEntry(
            input_inner,
            placeholder_text="Digite um domínio (ex: google.com)",
            height=45,
            font=ctk.CTkFont(size=15),
            corner_radius=10
        )
        self.domain_entry.pack(fill="x", pady=(0, 15))
        self.domain_entry.bind("<Return>", lambda e: self.start_scan())
        
        # Opções
        options_frame = ctk.CTkFrame(input_inner, fg_color="transparent")
        options_frame.pack(fill="x", pady=(0, 15))
        
        self.include_ports = ctk.CTkCheckBox(
            options_frame,
            text="Scan de Portas",
            font=ctk.CTkFont(size=13)
        )
        self.include_ports.pack(side="left", padx=(0, 20))
        self.include_ports.select()
        
        self.include_ssl = ctk.CTkCheckBox(
            options_frame,
            text="Verificar SSL",
            font=ctk.CTkFont(size=13)
        )
        self.include_ssl.pack(side="left", padx=(0, 20))
        self.include_ssl.select()
        
        self.include_whois = ctk.CTkCheckBox(
            options_frame,
            text="WHOIS",
            font=ctk.CTkFont(size=13)
        )
        self.include_whois.pack(side="left")
        self.include_whois.select()
        
        # Botões
        buttons_frame = ctk.CTkFrame(input_inner, fg_color="transparent")
        buttons_frame.pack(fill="x")
        
        self.scan_button = ctk.CTkButton(
            buttons_frame,
            text="🚀 Iniciar Scan Completo",
            height=45,
            font=ctk.CTkFont(size=15, weight="bold"),
            corner_radius=10,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self.start_scan
        )
        self.scan_button.pack(side="left", expand=True, fill="x", padx=(0, 10))
        
        self.quick_scan_button = ctk.CTkButton(
            buttons_frame,
            text="⚡ Scan Rápido",
            height=45,
            font=ctk.CTkFont(size=15),
            corner_radius=10,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            command=self.quick_scan
        )
        self.quick_scan_button.pack(side="left", expand=True, fill="x", padx=(10, 0))
        
        # Results Section
        self.results_frame = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            corner_radius=0
        )
        self.results_frame.pack(fill="both", expand=True, pady=(10, 0))
        
        # Placeholder
        self.placeholder = ctk.CTkLabel(
            self.results_frame,
            text="Os resultados aparecerão aqui",
            font=ctk.CTkFont(size=14),
            text_color=("gray50", "gray50")
        )
        self.placeholder.pack(pady=50)
    
    def start_scan(self):
        domain = self.domain_entry.get().strip()
        if not domain:
            messagebox.showwarning("Aviso", "Por favor, digite um domínio.")
            return
        
        self.app.run_full_scan(
            domain,
            include_ports=self.include_ports.get(),
            include_ssl=self.include_ssl.get()
        )
    
    def quick_scan(self):
        domain = self.domain_entry.get().strip()
        if not domain:
            messagebox.showwarning("Aviso", "Por favor, digite um domínio.")
            return
        
        self.app.run_quick_scan(domain)
    
    def show_results(self, result: FullScanResult | DNSResult):
        """Exibe os resultados na tela"""
        # Limpa resultados anteriores
        for widget in self.results_frame.winfo_children():
            widget.destroy()
        
        if isinstance(result, FullScanResult):
            dns_result = result.dns_result
        else:
            dns_result = result
            result = None
        
        if dns_result.error:
            error_card = ResultCard(self.results_frame, "Erro", "❌")
            error_card.pack(fill="x", pady=5, padx=5)
            error_card.add_row("Mensagem", dns_result.error, COLORS["danger"])
            return
        
        # Card DNS
        dns_card = ResultCard(self.results_frame, "Informações DNS", "🌐")
        dns_card.pack(fill="x", pady=5, padx=5)
        dns_card.add_row("Domínio", dns_result.domain)
        dns_card.add_row("Data/Hora", dns_result.timestamp)
        if dns_result.dns_server:
            dns_card.add_row("Servidor DNS", dns_result.dns_server)
        
        # Card IPv4
        if dns_result.ipv4:
            ipv4_card = ResultCard(self.results_frame, "Endereços IPv4", "📡")
            ipv4_card.pack(fill="x", pady=5, padx=5)
            ipv4_card.add_list(dns_result.ipv4)
        
        # Card IPv6
        if dns_result.ipv6:
            ipv6_card = ResultCard(self.results_frame, "Endereços IPv6", "🔗")
            ipv6_card.pack(fill="x", pady=5, padx=5)
            ipv6_card.add_list(dns_result.ipv6)
        
        # Card MX
        if dns_result.mx_records:
            mx_card = ResultCard(self.results_frame, "Servidores de Email (MX)", "📧")
            mx_card.pack(fill="x", pady=5, padx=5)
            for mx in dns_result.mx_records:
                mx_card.add_row(f"Prioridade {mx['priority']}", mx['server'])
        
        # Card NS
        if dns_result.ns_records:
            ns_card = ResultCard(self.results_frame, "Name Servers", "🖥️")
            ns_card.pack(fill="x", pady=5, padx=5)
            ns_card.add_list(dns_result.ns_records)
        
        # Resultados do Full Scan
        if result:
            # Geolocalização
            if result.geolocation and not result.geolocation.error:
                geo = result.geolocation
                geo_card = ResultCard(self.results_frame, "Geolocalização", "🌍")
                geo_card.pack(fill="x", pady=5, padx=5)
                geo_card.add_row("País", geo.country)
                geo_card.add_row("Região", geo.region)
                geo_card.add_row("Cidade", geo.city)
                geo_card.add_row("ISP", geo.isp)
                if geo.latitude and geo.longitude:
                    geo_card.add_row("Coordenadas", f"{geo.latitude}, {geo.longitude}")
            
            # Portas
            if result.open_ports:
                ports_card = ResultCard(self.results_frame, "Portas Abertas", "🔌")
                ports_card.pack(fill="x", pady=5, padx=5)
                ports_card.add_list([str(p) for p in result.open_ports])
            
            # Reverse DNS
            if result.reverse_dns:
                rdns_card = ResultCard(self.results_frame, "Reverse DNS", "🔄")
                rdns_card.pack(fill="x", pady=5, padx=5)
                rdns_card.add_row("Hostname", result.reverse_dns)
            
            # SSL
            if result.ssl_info and "error" not in result.ssl_info:
                ssl_info = result.ssl_info
                ssl_card = ResultCard(self.results_frame, "Certificado SSL", "🔒")
                ssl_card.pack(fill="x", pady=5, padx=5)
                ssl_card.add_row("Common Name", ssl_info.get("common_name"))
                ssl_card.add_row("Organização", ssl_info.get("organization"))
                ssl_card.add_row("Emissor", ssl_info.get("issuer", {}).get("O"))
                valid_text = "✅ Válido" if ssl_info.get("valid") else "❌ Expirado"
                valid_color = COLORS["success"] if ssl_info.get("valid") else COLORS["danger"]
                ssl_card.add_row("Status", valid_text, valid_color)
                ssl_card.add_row("Válido até", ssl_info.get("not_after"))
            
            # WHOIS
            if result.whois_info and "error" not in result.whois_info:
                whois_card = ResultCard(self.results_frame, "WHOIS", "📋")
                whois_card.pack(fill="x", pady=5, padx=5)
                whois_card.add_row("Registrar", result.whois_info.get("registrar"))
                whois_card.add_row("Criação", result.whois_info.get("creation_date"))
                whois_card.add_row("Expiração", result.whois_info.get("expiration_date"))
                whois_card.add_row("Organização", result.whois_info.get("organization"))
                whois_card.add_row("País", result.whois_info.get("country"))
        
        # Armazena resultado para salvar
        self.app.current_result = result if result else dns_result


class HelpPage(ctk.CTkFrame):
    """Página de ajuda"""
    
    def __init__(self, master, app: "DNSResolverApp"):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.setup_ui()
    
    def setup_ui(self):
        # Scrollable frame
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=20)
        
        # Título
        title = ctk.CTkLabel(
            scroll,
            text="📖 Como Usar",
            font=ctk.CTkFont(size=28, weight="bold")
        )
        title.pack(pady=(0, 20))
        
        # Seções de ajuda
        sections = [
            {
                "title": "🚀 Scan Completo",
                "content": """O Scan Completo coleta todas as informações disponíveis sobre um domínio:

• Registros DNS (A, AAAA, MX, NS, TXT, CNAME)
• Informações WHOIS (registrar, datas, contatos)
• Geolocalização do servidor
• Scan de portas abertas
• Informações do certificado SSL

Para usar: Digite o domínio e clique em "Iniciar Scan Completo"."""
            },
            {
                "title": "⚡ Scan Rápido",
                "content": """O Scan Rápido obtém apenas as informações básicas de DNS:

• Endereços IPv4 e IPv6
• Registros DNS principais

Ideal para consultas rápidas quando você precisa apenas dos IPs."""
            },
            {
                "title": "💾 Salvando Resultados",
                "content": """Você pode salvar os resultados em formato JSON:

1. Realize um scan (rápido ou completo)
2. Clique em "Arquivo" no menu
3. Selecione "Salvar Resultados"
4. Escolha o local e nome do arquivo

O arquivo JSON pode ser aberto em qualquer editor de texto."""
            },
            {
                "title": "⚙️ Opções de Scan",
                "content": """Personalize seu scan com as opções disponíveis:

• Scan de Portas: Verifica portas comuns abertas (21, 22, 80, 443, etc.)
• Verificar SSL: Obtém informações do certificado HTTPS
• WHOIS: Consulta informações de registro do domínio

Desmarque opções para um scan mais rápido."""
            },
            {
                "title": "🎨 Temas",
                "content": """Alterne entre tema claro e escuro:

• Clique em "Configurações" no menu lateral
• Ou use o menu "Visualizar" > "Alternar Tema"

A preferência é salva automaticamente."""
            },
            {
                "title": "⚠️ Notas Importantes",
                "content": """• Alguns domínios podem bloquear consultas WHOIS
• O scan de portas pode demorar alguns segundos
• Sempre use esta ferramenta de forma ética e legal
• Não faça scans em domínios sem autorização"""
            }
        ]
        
        for section in sections:
            card = ctk.CTkFrame(scroll, fg_color=("gray85", "gray17"), corner_radius=15)
            card.pack(fill="x", pady=10)
            
            section_title = ctk.CTkLabel(
                card,
                text=section["title"],
                font=ctk.CTkFont(size=18, weight="bold"),
                anchor="w"
            )
            section_title.pack(fill="x", padx=20, pady=(15, 5))
            
            content = ctk.CTkLabel(
                card,
                text=section["content"],
                font=ctk.CTkFont(size=13),
                anchor="w",
                justify="left",
                wraplength=600
            )
            content.pack(fill="x", padx=20, pady=(5, 15))


class SettingsPage(ctk.CTkFrame):
    """Página de configurações"""
    
    def __init__(self, master, app: "DNSResolverApp"):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.setup_ui()
    
    def setup_ui(self):
        # Título
        title = ctk.CTkLabel(
            self,
            text="⚙️ Configurações",
            font=ctk.CTkFont(size=28, weight="bold")
        )
        title.pack(pady=(20, 30))
        
        # Card de aparência
        appearance_card = ctk.CTkFrame(self, fg_color=("gray85", "gray17"), corner_radius=15)
        appearance_card.pack(fill="x", padx=20, pady=10)
        
        appearance_title = ctk.CTkLabel(
            appearance_card,
            text="🎨 Aparência",
            font=ctk.CTkFont(size=18, weight="bold"),
            anchor="w"
        )
        appearance_title.pack(fill="x", padx=20, pady=(15, 10))
        
        # Tema
        theme_frame = ctk.CTkFrame(appearance_card, fg_color="transparent")
        theme_frame.pack(fill="x", padx=20, pady=(0, 15))
        
        theme_label = ctk.CTkLabel(
            theme_frame,
            text="Tema:",
            font=ctk.CTkFont(size=14)
        )
        theme_label.pack(side="left")
        
        self.theme_menu = ctk.CTkOptionMenu(
            theme_frame,
            values=["Sistema", "Claro", "Escuro"],
            command=self.change_theme,
            width=150
        )
        self.theme_menu.pack(side="right")
        self.theme_menu.set("Sistema")
        
        # Card de rede
        network_card = ctk.CTkFrame(self, fg_color=("gray85", "gray17"), corner_radius=15)
        network_card.pack(fill="x", padx=20, pady=10)
        
        network_title = ctk.CTkLabel(
            network_card,
            text="🌐 Rede",
            font=ctk.CTkFont(size=18, weight="bold"),
            anchor="w"
        )
        network_title.pack(fill="x", padx=20, pady=(15, 10))
        
        # Timeout
        timeout_frame = ctk.CTkFrame(network_card, fg_color="transparent")
        timeout_frame.pack(fill="x", padx=20, pady=(0, 10))
        
        timeout_label = ctk.CTkLabel(
            timeout_frame,
            text="Timeout (segundos):",
            font=ctk.CTkFont(size=14)
        )
        timeout_label.pack(side="left")
        
        self.timeout_entry = ctk.CTkEntry(timeout_frame, width=80)
        self.timeout_entry.pack(side="right")
        self.timeout_entry.insert(0, "5")
        
        # DNS Server
        dns_frame = ctk.CTkFrame(network_card, fg_color="transparent")
        dns_frame.pack(fill="x", padx=20, pady=(0, 15))
        
        dns_label = ctk.CTkLabel(
            dns_frame,
            text="Servidor DNS:",
            font=ctk.CTkFont(size=14)
        )
        dns_label.pack(side="left")
        
        self.dns_menu = ctk.CTkOptionMenu(
            dns_frame,
            values=["8.8.8.8 (Google)", "1.1.1.1 (Cloudflare)", "9.9.9.9 (Quad9)"],
            width=180
        )
        self.dns_menu.pack(side="right")
        
        # Botão salvar
        save_button = ctk.CTkButton(
            self,
            text="💾 Salvar Configurações",
            height=40,
            font=ctk.CTkFont(size=14, weight="bold"),
            corner_radius=10,
            command=self.save_settings
        )
        save_button.pack(pady=30)
    
    def change_theme(self, choice):
        themes = {"Sistema": "system", "Claro": "light", "Escuro": "dark"}
        ctk.set_appearance_mode(themes.get(choice, "system"))
    
    def save_settings(self):
        try:
            timeout = int(self.timeout_entry.get())
            self.app.resolver.config.TIMEOUT = timeout
            messagebox.showinfo("Sucesso", "Configurações salvas!")
        except ValueError:
            messagebox.showerror("Erro", "Timeout deve ser um número inteiro.")


# ═══════════════════════════════════════════════════════════════
# 🎨 APLICAÇÃO PRINCIPAL
# ═══════════════════════════════════════════════════════════════

class DNSResolverApp(ctk.CTk):
    """Aplicação principal"""
    
    def __init__(self):
        super().__init__()
        
        # Configurações da janela
        self.title("DNS Resolver Pro")
        self.geometry("1100x750")
        self.minsize(900, 600)
        
        # Tema
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        # Resolver
        self.resolver = DNSResolver()
        self.current_result = None
        self.scan_thread = None
        
        # Setup UI
        self.setup_menu()
        self.setup_ui()
        
        # Bind close
        self.protocol("WM_DELETE_WINDOW", self.on_close)
    
    def setup_menu(self):
        """Configura a barra de menu"""
        self.menubar = tk.Menu(self)
        self.config(menu=self.menubar)
        
        # Menu Arquivo
        file_menu = tk.Menu(self.menubar, tearoff=0)
        self.menubar.add_cascade(label="Arquivo", menu=file_menu)
        file_menu.add_command(label="💾 Salvar Resultados", command=self.save_results)
        file_menu.add_command(label="📂 Abrir JSON", command=self.open_json)
        file_menu.add_separator()
        file_menu.add_command(label="🚪 Sair", command=self.on_close)
        
        # Menu Visualizar
        view_menu = tk.Menu(self.menubar, tearoff=0)
        self.menubar.add_cascade(label="Visualizar", menu=view_menu)
        view_menu.add_command(label="🌙 Alternar Tema", command=self.toggle_theme)
        
        # Menu Ajuda
        help_menu = tk.Menu(self.menubar, tearoff=0)
        self.menubar.add_cascade(label="Ajuda", menu=help_menu)
        help_menu.add_command(label="📖 Como Usar", command=lambda: self.show_page("help"))
        help_menu.add_command(label="ℹ️ Sobre", command=self.show_about)
    
    def setup_ui(self):
        """Configura a interface principal"""
        # Container principal
        self.main_container = ctk.CTkFrame(self, fg_color="transparent")
        self.main_container.pack(fill="both", expand=True)
        
        # Sidebar
        self.sidebar = ctk.CTkFrame(self.main_container, width=200, corner_radius=0)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        
        # Logo na sidebar
        logo_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        logo_frame.pack(fill="x", pady=20)
        
        logo = ctk.CTkLabel(
            logo_frame,
            text="🔍",
            font=ctk.CTkFont(size=40)
        )
        logo.pack()
        
        app_name = ctk.CTkLabel(
            logo_frame,
            text="DNS Resolver",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        app_name.pack()
        
        version = ctk.CTkLabel(
            logo_frame,
            text="v3.0.0",
            font=ctk.CTkFont(size=11),
            text_color=("gray50", "gray50")
        )
        version.pack()
        
        # Botões de navegação
        nav_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        nav_frame.pack(fill="x", pady=20)
        
        self.nav_buttons = {}
        nav_items = [
            ("home", "🏠 Início", "home"),
            ("help", "📖 Ajuda", "help"),
            ("settings", "⚙️ Configurações", "settings"),
        ]
        
        for key, text, page in nav_items:
            btn = ctk.CTkButton(
                nav_frame,
                text=text,
                height=40,
                font=ctk.CTkFont(size=14),
                corner_radius=10,
                fg_color="transparent",
                text_color=("gray10", "gray90"),
                hover_color=("gray75", "gray25"),
                anchor="w",
                command=lambda p=page: self.show_page(p)
            )
            btn.pack(fill="x", padx=10, pady=3)
            self.nav_buttons[key] = btn
        
        # Botão cancelar (hidden by default)
        self.cancel_button = ctk.CTkButton(
            self.sidebar,
            text="❌ Cancelar Scan",
            height=40,
            font=ctk.CTkFont(size=14),
            corner_radius=10,
            fg_color=COLORS["danger"],
            hover_color="#C62828",
            command=self.cancel_scan
        )
        
        # Área de conteúdo
        self.content_area = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.content_area.pack(side="left", fill="both", expand=True)
        
        # Status bar
        self.status_bar = StatusBar(self)
        self.status_bar.pack(side="bottom", fill="x")
        
        # Páginas
        self.pages = {}
        self.pages["home"] = HomePage(self.content_area, self)
        self.pages["help"] = HelpPage(self.content_area, self)
        self.pages["settings"] = SettingsPage(self.content_area, self)
        
        # Mostra página inicial
        self.show_page("home")
    
    def show_page(self, page_name: str):
        """Mostra uma página específica"""
        for page in self.pages.values():
            page.pack_forget()
        
        if page_name in self.pages:
            self.pages[page_name].pack(fill="both", expand=True, padx=20, pady=20)
        
        # Atualiza botões de navegação
        for key, btn in self.nav_buttons.items():
            if key == page_name:
                btn.configure(fg_color=("gray75", "gray25"))
            else:
                btn.configure(fg_color="transparent")
    
    def toggle_theme(self):
        """Alterna entre tema claro e escuro"""
        current = ctk.get_appearance_mode()
        new_theme = "light" if current == "Dark" else "dark"
        ctk.set_appearance_mode(new_theme)
    
    def run_full_scan(self, domain: str, include_ports: bool = True, include_ssl: bool = True):
        """Executa scan completo em thread separada"""
        if self.scan_thread and self.scan_thread.is_alive():
            messagebox.showwarning("Aviso", "Um scan já está em andamento.")
            return
        
        domain = self.resolver.clean_domain(domain)
        self.cancel_button.pack(side="bottom", fill="x", padx=10, pady=10)
        
        def scan():
            try:
                result = self.resolver.full_scan(
                    domain,
                    include_ports=include_ports,
                    include_ssl=include_ssl,
                    progress_callback=lambda p: self.after(0, lambda: self.status_bar.set_progress(p)),
                    status_callback=lambda s: self.after(0, lambda: self.status_bar.set_status(s))
                )
                self.after(0, lambda: self.on_scan_complete(result))
            except Exception as e:
                self.after(0, lambda: self.on_scan_error(str(e)))
        
        self.scan_thread = threading.Thread(target=scan, daemon=True)
        self.scan_thread.start()
    
    def run_quick_scan(self, domain: str):
        """Executa scan rápido"""
        domain = self.resolver.clean_domain(domain)
        self.status_bar.set_status("🔍 Resolvendo DNS...")
        self.status_bar.set_progress(0.5)
        
        def scan():
            try:
                result = self.resolver.resolve_with_dns_server(domain)
                self.after(0, lambda: self.on_scan_complete(result))
            except Exception as e:
                self.after(0, lambda: self.on_scan_error(str(e)))
        
        threading.Thread(target=scan, daemon=True).start()
    
    def on_scan_complete(self, result):
        """Callback quando scan termina"""
        self.cancel_button.pack_forget()
        self.status_bar.set_status("✅ Scan completo!")
        self.status_bar.set_progress(1.0)
        self.current_result = result
        self.pages["home"].show_results(result)
    
    def on_scan_error(self, error: str):
        """Callback quando scan falha"""
        self.cancel_button.pack_forget()
        self.status_bar.set_status(f"❌ Erro: {error}")
        self.status_bar.set_progress(0)
        messagebox.showerror("Erro", f"Erro durante o scan:\n{error}")
    
    def cancel_scan(self):
        """Cancela scan em andamento"""
        self.resolver.cancel()
        self.cancel_button.pack_forget()
        self.status_bar.set_status("⚠️ Scan cancelado")
        self.status_bar.set_progress(0)
    
    def save_results(self):
        """Salva resultados em JSON"""
        if not self.current_result:
            messagebox.showwarning("Aviso", "Nenhum resultado para salvar. Faça um scan primeiro.")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile=f"dns_scan_{datetime.now():%Y%m%d_%H%M%S}.json"
        )
        
        if filename:
            try:
                data = self.current_result.to_dict() if hasattr(self.current_result, 'to_dict') else asdict(self.current_result)
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, ensure_ascii=False, default=str)
                messagebox.showinfo("Sucesso", f"Resultados salvos em:\n{filename}")
            except Exception as e:
                messagebox.showerror("Erro", f"Erro ao salvar:\n{e}")
    
    def open_json(self):
        """Abre arquivo JSON"""
        filename = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                # Mostra em nova janela
                self.show_json_viewer(data, filename)
            except Exception as e:
                messagebox.showerror("Erro", f"Erro ao abrir:\n{e}")
    
    def show_json_viewer(self, data: dict, filename: str):
        """Mostra visualizador de JSON"""
        viewer = ctk.CTkToplevel(self)
        viewer.title(f"JSON Viewer - {Path(filename).name}")
        viewer.geometry("600x500")
        
        text = ctk.CTkTextbox(viewer, font=ctk.CTkFont(family="Consolas", size=12))
        text.pack(fill="both", expand=True, padx=10, pady=10)
        text.insert("1.0", json.dumps(data, indent=2, ensure_ascii=False, default=str))
        text.configure(state="disabled")
    
    def show_about(self):
        """Mostra janela Sobre"""
        about = ctk.CTkToplevel(self)
        about.title("Sobre")
        about.geometry("400x300")
        about.resizable(False, False)
        
        logo = ctk.CTkLabel(about, text="🔍", font=ctk.CTkFont(size=50))
        logo.pack(pady=(30, 10))
        
        title = ctk.CTkLabel(
            about,
            text="DNS Resolver Pro",
            font=ctk.CTkFont(size=24, weight="bold")
        )
        title.pack()
        
        version = ctk.CTkLabel(
            about,
            text="Versão 3.0.0 GUI",
            font=ctk.CTkFont(size=14),
            text_color=("gray40", "gray60")
        )
        version.pack(pady=(5, 20))
        
        desc = ctk.CTkLabel(
            about,
            text="Ferramenta para obter informações\ndetalhadas sobre domínios e IPs",
            font=ctk.CTkFont(size=13),
            justify="center"
        )
        desc.pack()
        
        author = ctk.CTkLabel(
            about,
            text="Desenvolvido por Ethical Hacker",
            font=ctk.CTkFont(size=12),
            text_color=("gray40", "gray60")
        )
        author.pack(pady=(30, 0))
    
    def on_close(self):
        """Fecha a aplicação"""
        self.resolver.cancel()
        self.resolver.close()
        self.destroy()


# ═══════════════════════════════════════════════════════════════
# 🚀 MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    app = DNSResolverApp()
    app.mainloop()


if __name__ == "__main__":
    main()