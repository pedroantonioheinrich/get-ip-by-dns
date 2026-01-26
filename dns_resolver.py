#!/usr/bin/env python3
"""
DNS Resolver e IP Lookup Tool
Autor: Ethical Hacker
Descrição: Obtém informações de IP, localização e dados de rede para domínios
Versão: 2.0.0
"""

from __future__ import annotations

import argparse
import json
import logging
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import dns.resolver
import ipaddress
import requests
import whois
from colorama import Fore, Style, init

# Tenta importar OpenSSL (opcional)
try:
    import OpenSSL
    HAS_OPENSSL = True
except ImportError:
    HAS_OPENSSL = False

# ═══════════════════════════════════════════════════════════════
# 🔧 CONFIGURAÇÕES E CONSTANTES
# ═══════════════════════════════════════════════════════════════

init(autoreset=True)

# Configuração de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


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
    
    # Headers HTTP
    USER_AGENT: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
    
    # Servidores DNS públicos
    DNS_SERVERS: tuple[str, ...] = (
        "8.8.8.8",      # Google Primary
        "8.8.4.4",      # Google Secondary
        "1.1.1.1",      # Cloudflare Primary
        "1.0.0.1",      # Cloudflare Secondary
        "9.9.9.9",      # Quad9
        "208.67.222.222",  # OpenDNS
    )
    
    # Portas comuns para scan
    COMMON_PORTS: tuple[int, ...] = (
        21, 22, 23, 25, 53, 80, 110, 143, 
        443, 465, 587, 993, 995, 3306, 3389, 8080, 8443
    )
    
    # APIs de geolocalização
    GEOIP_SERVICES: tuple[str, ...] = (
        "http://ip-api.com/json/{ip}",
        "https://ipinfo.io/{ip}/json",
    )


# ═══════════════════════════════════════════════════════════════
# 📦 DATACLASSES PARA ESTRUTURAR DADOS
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
        """Converte para dicionário"""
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
        """Converte para dicionário"""
        result = {
            "dns": self.dns_result.to_dict(),
            "whois": self.whois_info,
            "geolocation": asdict(self.geolocation) if self.geolocation else None,
            "open_ports": self.open_ports,
            "reverse_dns": self.reverse_dns,
            "ssl": self.ssl_info
        }
        return result


# ═══════════════════════════════════════════════════════════════
# 🎨 UTILITÁRIOS DE FORMATAÇÃO
# ═══════════════════════════════════════════════════════════════

class ColorPrinter:
    """Utilitário para impressão colorida"""
    
    @staticmethod
    def info(msg: str) -> None:
        print(f"{Fore.CYAN}[*] {msg}{Style.RESET_ALL}")
    
    @staticmethod
    def success(msg: str) -> None:
        print(f"{Fore.GREEN}[✓] {msg}{Style.RESET_ALL}")
    
    @staticmethod
    def warning(msg: str) -> None:
        print(f"{Fore.YELLOW}[!] {msg}{Style.RESET_ALL}")
    
    @staticmethod
    def error(msg: str) -> None:
        print(f"{Fore.RED}[✗] {msg}{Style.RESET_ALL}")
    
    @staticmethod
    def header(msg: str) -> None:
        print(f"\n{Fore.CYAN}{'═' * 60}")
        print(f"{Fore.YELLOW}{msg}")
        print(f"{Fore.CYAN}{'═' * 60}{Style.RESET_ALL}")
    
    @staticmethod
    def label(label: str, value: str) -> None:
        print(f"{Fore.GREEN}{label}:{Fore.WHITE} {value}")


printer = ColorPrinter()


# ═══════════════════════════════════════════════════════════════
# 🔧 CLASSE PRINCIPAL
# ═══════════════════════════════════════════════════════════════

class DNSResolver:
    """
    Resolvedor DNS avançado com suporte a múltiplas consultas.
    
    Attributes:
        config: Configurações da aplicação
        session: Sessão HTTP reutilizável
    """
    
    def __init__(self, config: Optional[Config] = None) -> None:
        """
        Inicializa o resolvedor DNS.
        
        Args:
            config: Configurações customizadas (opcional)
        """
        self.config = config or Config()
        self._session: Optional[requests.Session] = None
        logger.debug("DNSResolver inicializado")
    
    @property
    def session(self) -> requests.Session:
        """Sessão HTTP lazy-loaded e reutilizável"""
        if self._session is None:
            self._session = requests.Session()
            self._session.headers.update({
                "User-Agent": self.config.USER_AGENT,
                "Accept": "application/json",
            })
        return self._session
    
    def __enter__(self) -> "DNSResolver":
        return self
    
    def __exit__(self, *args) -> None:
        self.close()
    
    def close(self) -> None:
        """Fecha a sessão HTTP"""
        if self._session:
            self._session.close()
            self._session = None
    
    # ───────────────────────────────────────────────────────────
    # 🔧 MÉTODOS UTILITÁRIOS
    # ───────────────────────────────────────────────────────────
    
    @staticmethod
    def clean_domain(domain: str) -> str:
        """
        Limpa e normaliza o domínio.
        
        Args:
            domain: Domínio bruto (pode conter protocolo, www, etc.)
            
        Returns:
            Domínio limpo e normalizado
        """
        domain = domain.strip().lower()
        
        # Remove protocolo
        if domain.startswith(("http://", "https://")):
            parsed = urlparse(domain)
            domain = parsed.netloc or parsed.path
        
        # Remove path e query
        domain = domain.split("/")[0].split("?")[0].split("#")[0]
        
        # Remove www (opcional)
        if domain.startswith("www."):
            domain = domain[4:]
        
        # Remove porta se presente
        if ":" in domain:
            domain = domain.split(":")[0]
        
        return domain
    
    @staticmethod
    def is_valid_ip(ip: str) -> bool:
        """Verifica se é um IP válido"""
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """Verifica se é um IP privado/local"""
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False
    
    # ───────────────────────────────────────────────────────────
    # 🌐 RESOLUÇÃO DNS
    # ───────────────────────────────────────────────────────────
    
    def resolve_ip_simple(self, domain: str) -> dict[str, Optional[str]]:
        """
        Resolução simples usando socket.
        
        Args:
            domain: Domínio para resolver
            
        Returns:
            Dicionário com IPv4 ou erro
        """
        try:
            ip = socket.gethostbyname(domain)
            return {"ipv4": ip, "error": None}
        except socket.gaierror as e:
            logger.warning(f"Falha ao resolver {domain}: {e}")
            return {"ipv4": None, "error": "Domínio não encontrado"}
        except socket.timeout:
            return {"ipv4": None, "error": "Timeout"}
        except Exception as e:
            logger.exception(f"Erro inesperado ao resolver {domain}")
            return {"ipv4": None, "error": str(e)}
    
    def resolve_all_ips(self, domain: str) -> DNSResult:
        """
        Obtém todos os IPs (IPv4 e IPv6) do domínio.
        
        Args:
            domain: Domínio para resolver
            
        Returns:
            DNSResult com todos os IPs encontrados
        """
        result = DNSResult(domain=domain)
        
        try:
            addr_info = socket.getaddrinfo(
                domain, 
                None, 
                socket.AF_UNSPEC,
                socket.SOCK_STREAM
            )
            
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
            
            logger.info(f"Resolvido {domain}: {len(result.ipv4)} IPv4, {len(result.ipv6)} IPv6")
            
        except socket.gaierror:
            result.error = "Domínio não encontrado"
            logger.warning(f"Domínio não encontrado: {domain}")
        except Exception as e:
            result.error = str(e)
            logger.exception(f"Erro ao resolver {domain}")
        
        return result
    
    def resolve_with_dns_server(
        self, 
        domain: str, 
        dns_server: str = "8.8.8.8"
    ) -> DNSResult:
        """
        Resolve usando um servidor DNS específico.
        
        Args:
            domain: Domínio para resolver
            dns_server: Servidor DNS a usar
            
        Returns:
            DNSResult com registros DNS detalhados
        """
        result = DNSResult(domain=domain, dns_server=dns_server)
        
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [dns_server]
            resolver.timeout = self.config.TIMEOUT
            resolver.lifetime = self.config.TIMEOUT
            
            # Define os tipos de registro para consultar
            record_mapping = {
                DNSRecordType.A: ("a_records", lambda r: str(r)),
                DNSRecordType.AAAA: ("aaaa_records", lambda r: str(r)),
                DNSRecordType.CNAME: ("cname_records", lambda r: str(r)),
                DNSRecordType.NS: ("ns_records", lambda r: str(r)),
                DNSRecordType.TXT: ("txt_records", lambda r: str(r)),
            }
            
            # Consulta cada tipo de registro
            for record_type, (attr_name, parser) in record_mapping.items():
                records = self._query_dns_record(resolver, domain, record_type.value, parser)
                setattr(result, attr_name, records)
            
            # MX tem tratamento especial
            result.mx_records = self._query_mx_records(resolver, domain)
            
            # Popula IPv4/IPv6 a partir dos registros A/AAAA
            result.ipv4 = result.a_records.copy()
            result.ipv6 = result.aaaa_records.copy()
            
        except Exception as e:
            result.error = str(e)
            logger.exception(f"Erro DNS para {domain} usando {dns_server}")
        
        return result
    
    def _query_dns_record(
        self, 
        resolver: dns.resolver.Resolver,
        domain: str,
        record_type: str,
        parser: callable
    ) -> list:
        """Consulta um tipo específico de registro DNS"""
        records = []
        try:
            answers = resolver.resolve(domain, record_type)
            records = [parser(rdata) for rdata in answers]
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.Timeout,
            dns.resolver.NoNameservers
        ):
            pass
        except Exception as e:
            logger.debug(f"Erro ao consultar {record_type} para {domain}: {e}")
        return records
    
    def _query_mx_records(
        self, 
        resolver: dns.resolver.Resolver, 
        domain: str
    ) -> list[dict]:
        """Consulta registros MX"""
        records = []
        try:
            answers = resolver.resolve(domain, "MX")
            for rdata in answers:
                records.append({
                    "priority": rdata.preference,
                    "server": str(rdata.exchange).rstrip(".")
                })
            # Ordena por prioridade
            records.sort(key=lambda x: x["priority"])
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.Timeout,
            dns.resolver.NoNameservers
        ):
            pass
        return records
    
    def check_multiple_dns_servers(self, domain: str) -> dict[str, DNSResult]:
        """
        Testa resolução em múltiplos servidores DNS.
        
        Args:
            domain: Domínio para testar
            
        Returns:
            Dicionário com resultados de cada servidor
        """
        results: dict[str, DNSResult] = {}
        
        with ThreadPoolExecutor(max_workers=self.config.MAX_WORKERS) as executor:
            future_to_dns = {
                executor.submit(self.resolve_with_dns_server, domain, dns): dns
                for dns in self.config.DNS_SERVERS
            }
            
            for future in as_completed(future_to_dns, timeout=self.config.TIMEOUT * 2):
                dns_server = future_to_dns[future]
                try:
                    results[dns_server] = future.result()
                except Exception as e:
                    results[dns_server] = DNSResult(
                        domain=domain, 
                        dns_server=dns_server,
                        error=str(e)
                    )
        
        return results
    
    # ───────────────────────────────────────────────────────────
    # 🌍 GEOLOCALIZAÇÃO
    # ───────────────────────────────────────────────────────────
    
    @lru_cache(maxsize=100)
    def get_geolocation(self, ip: str) -> GeoLocation:
        """
        Obtém geolocalização do IP (com cache).
        
        Args:
            ip: Endereço IP
            
        Returns:
            GeoLocation com dados de localização
        """
        if not self.is_valid_ip(ip) or self.is_private_ip(ip):
            return GeoLocation(ip=ip, error="IP privado ou inválido")
        
        for service_template in self.config.GEOIP_SERVICES:
            try:
                url = service_template.format(ip=ip)
                response = self.session.get(url, timeout=self.config.TIMEOUT)
                
                if response.status_code != 200:
                    continue
                
                data = response.json()
                
                # Normaliza dados de diferentes APIs
                return self._parse_geolocation_response(ip, url, data)
                
            except requests.RequestException as e:
                logger.debug(f"Falha em {url}: {e}")
                continue
            except json.JSONDecodeError:
                continue
        
        return GeoLocation(ip=ip, error="Serviços de geolocalização indisponíveis")
    
    def _parse_geolocation_response(
        self, 
        ip: str, 
        url: str, 
        data: dict
    ) -> GeoLocation:
        """Parseia resposta de APIs de geolocalização"""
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
    
    # ───────────────────────────────────────────────────────────
    # 📋 WHOIS
    # ───────────────────────────────────────────────────────────
    
    def get_whois(self, domain: str) -> dict:
        """
        Obtém informações WHOIS do domínio.
        
        Args:
            domain: Domínio para consultar
            
        Returns:
            Dicionário com informações WHOIS
        """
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
                "dnssec": getattr(w, "dnssec", None)
            }
            
        except whois.parser.PywhoisError as e:
            logger.warning(f"WHOIS falhou para {domain}: {e}")
            return {"error": f"WHOIS indisponível: {e}"}
        except Exception as e:
            logger.exception(f"Erro WHOIS para {domain}")
            return {"error": str(e)}
    
    @staticmethod
    def _normalize_whois_field(value) -> Optional[list | str]:
        """Normaliza campos WHOIS que podem ser lista ou string"""
        if value is None:
            return None
        if isinstance(value, list):
            return [str(v).lower() if isinstance(v, str) else str(v) for v in value]
        return str(value)
    
    @staticmethod
    def _format_date(date_value) -> Optional[str]:
        """Formata datas do WHOIS"""
        if date_value is None:
            return None
        if isinstance(date_value, list):
            date_value = date_value[0]
        if isinstance(date_value, datetime):
            return date_value.isoformat()
        return str(date_value)
    
    # ───────────────────────────────────────────────────────────
    # 🔌 SCAN DE PORTAS
    # ───────────────────────────────────────────────────────────
    
    def scan_ports(
        self, 
        ip: str, 
        ports: Optional[tuple[int, ...]] = None
    ) -> list[int]:
        """
        Verifica portas abertas em um IP.
        
        Args:
            ip: Endereço IP para escanear
            ports: Tuple de portas (usa padrão se None)
            
        Returns:
            Lista de portas abertas
        """
        if ports is None:
            ports = self.config.COMMON_PORTS
        
        open_ports: list[int] = []
        
        def check_port(port: int) -> Optional[int]:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(self.config.PORT_SCAN_TIMEOUT)
                    if sock.connect_ex((ip, port)) == 0:
                        return port
            except (socket.error, OSError):
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=self.config.MAX_WORKERS) as executor:
            results = executor.map(check_port, ports)
            open_ports = [p for p in results if p is not None]
        
        logger.info(f"Scan de portas em {ip}: {len(open_ports)} abertas")
        return sorted(open_ports)
    
    # ───────────────────────────────────────────────────────────
    # 🔄 REVERSE DNS
    # ───────────────────────────────────────────────────────────
    
    def reverse_dns(self, ip: str) -> Optional[str]:
        """
        Realiza lookup reverso de DNS.
        
        Args:
            ip: Endereço IP
            
        Returns:
            Hostname ou None
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror):
            return None
        except Exception as e:
            logger.debug(f"Reverse DNS falhou para {ip}: {e}")
            return None
    
    # ───────────────────────────────────────────────────────────
    # 🔒 SSL/TLS
    # ───────────────────────────────────────────────────────────
    
    def get_ssl_info(self, domain: str, port: int = 443) -> dict:
        """
        Obtém informações do certificado SSL/TLS.
        
        Args:
            domain: Domínio para verificar
            port: Porta HTTPS (padrão: 443)
            
        Returns:
            Dicionário com informações do certificado
        """
        if not HAS_OPENSSL:
            return {"error": "OpenSSL não instalado (pip install pyopenssl)"}
        
        try:
            cert_pem = ssl.get_server_certificate(
                (domain, port), 
                timeout=self.config.TIMEOUT
            )
            x509 = OpenSSL.crypto.load_certificate(
                OpenSSL.crypto.FILETYPE_PEM, 
                cert_pem
            )
            
            # Decodifica componentes
            subject = {
                k.decode(): v.decode() 
                for k, v in x509.get_subject().get_components()
            }
            issuer = {
                k.decode(): v.decode() 
                for k, v in x509.get_issuer().get_components()
            }
            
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
            
        except ssl.SSLError as e:
            return {"error": f"Erro SSL: {e}"}
        except socket.timeout:
            return {"error": "Timeout na conexão SSL"}
        except Exception as e:
            logger.exception(f"Erro ao obter SSL de {domain}")
            return {"error": str(e)}
    
    # ───────────────────────────────────────────────────────────
    # 🔍 SCAN COMPLETO
    # ───────────────────────────────────────────────────────────
    
    def full_scan(
        self, 
        domain: str,
        include_ports: bool = True,
        include_ssl: bool = True
    ) -> FullScanResult:
        """
        Realiza scan completo do domínio.
        
        Args:
            domain: Domínio para escanear
            include_ports: Incluir scan de portas
            include_ssl: Incluir informações SSL
            
        Returns:
            FullScanResult com todas as informações
        """
        printer.info(f"Iniciando scan completo de {domain}...")
        
        # DNS
        dns_result = self.resolve_with_dns_server(domain)
        
        result = FullScanResult(dns_result=dns_result)
        
        # WHOIS
        printer.info("Consultando WHOIS...")
        result.whois_info = self.get_whois(domain)
        
        # Se temos um IP, fazemos mais consultas
        if dns_result.ipv4:
            primary_ip = dns_result.ipv4[0]
            
            # Geolocalização
            printer.info("Obtendo geolocalização...")
            result.geolocation = self.get_geolocation(primary_ip)
            
            # Reverse DNS
            result.reverse_dns = self.reverse_dns(primary_ip)
            
            # Portas
            if include_ports:
                printer.info("Escaneando portas...")
                result.open_ports = self.scan_ports(primary_ip)
        
        # SSL
        if include_ssl:
            printer.info("Verificando certificado SSL...")
            result.ssl_info = self.get_ssl_info(domain)
        
        return result
    
    # ───────────────────────────────────────────────────────────
    # 📤 OUTPUT
    # ───────────────────────────────────────────────────────────
    
    def print_results(self, result: DNSResult | FullScanResult, verbose: bool = False) -> None:
        """Imprime resultados formatados"""
        
        if isinstance(result, FullScanResult):
            dns_result = result.dns_result
        else:
            dns_result = result
        
        if dns_result.error:
            printer.error(f"Erro: {dns_result.error}")
            return
        
        printer.header("INFORMAÇÕES DO DOMÍNIO")
        printer.label("Domínio", dns_result.domain)
        printer.label("Data/Hora", dns_result.timestamp)
        
        if dns_result.dns_server:
            printer.label("Servidor DNS", dns_result.dns_server)
        
        # IPv4
        if dns_result.ipv4:
            print(f"\n{Fore.YELLOW}Endereços IPv4:{Style.RESET_ALL}")
            for i, ip in enumerate(dns_result.ipv4, 1):
                print(f"  {i}. {Fore.GREEN}{ip}{Style.RESET_ALL}")
        
        # IPv6
        if dns_result.ipv6:
            print(f"\n{Fore.YELLOW}Endereços IPv6:{Style.RESET_ALL}")
            for i, ip in enumerate(dns_result.ipv6, 1):
                print(f"  {i}. {Fore.CYAN}{ip}{Style.RESET_ALL}")
        
        # Registros DNS detalhados
        if verbose and dns_result.mx_records:
            print(f"\n{Fore.YELLOW}Registros MX:{Style.RESET_ALL}")
            for mx in dns_result.mx_records:
                print(f"  • {mx['server']} (prioridade: {mx['priority']})")
        
        if verbose and dns_result.ns_records:
            print(f"\n{Fore.YELLOW}Name Servers:{Style.RESET_ALL}")
            for ns in dns_result.ns_records:
                print(f"  • {ns}")
        
        # Informações extras do FullScanResult
        if isinstance(result, FullScanResult):
            # Geolocalização
            if result.geolocation and not result.geolocation.error:
                geo = result.geolocation
                print(f"\n{Fore.YELLOW}Geolocalização:{Style.RESET_ALL}")
                print(f"  País: {geo.country or 'N/A'}")
                print(f"  Região: {geo.region or 'N/A'}")
                print(f"  Cidade: {geo.city or 'N/A'}")
                print(f"  ISP: {geo.isp or 'N/A'}")
            
            # Portas abertas
            if result.open_ports:
                print(f"\n{Fore.YELLOW}Portas Abertas:{Style.RESET_ALL}")
                print(f"  {', '.join(map(str, result.open_ports))}")
            
            # Reverse DNS
            if result.reverse_dns:
                print(f"\n{Fore.YELLOW}Reverse DNS:{Style.RESET_ALL}")
                print(f"  {result.reverse_dns}")
            
            # SSL
            if result.ssl_info and "error" not in result.ssl_info:
                ssl_info = result.ssl_info
                print(f"\n{Fore.YELLOW}Certificado SSL:{Style.RESET_ALL}")
                print(f"  CN: {ssl_info.get('common_name', 'N/A')}")
                print(f"  Emissor: {ssl_info.get('issuer', {}).get('O', 'N/A')}")
                valid = "✓ Válido" if ssl_info.get("valid") else "✗ Expirado"
                color = Fore.GREEN if ssl_info.get("valid") else Fore.RED
                print(f"  Status: {color}{valid}{Style.RESET_ALL}")
    
    def save_results(
        self, 
        result: DNSResult | FullScanResult, 
        filename: Optional[str] = None
    ) -> Path:
        """
        Salva resultados em arquivo JSON.
        
        Args:
            result: Resultado para salvar
            filename: Nome do arquivo (gerado se None)
            
        Returns:
            Path do arquivo salvo
        """
        if filename is None:
            if isinstance(result, FullScanResult):
                domain = result.dns_result.domain
            else:
                domain = result.domain
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"dns_scan_{domain}_{timestamp}.json"
        
        filepath = Path(filename)
        
        data = result.to_dict()
        
        with filepath.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        
        printer.success(f"Resultados salvos em: {filepath}")
        return filepath


# ═══════════════════════════════════════════════════════════════
# 🚀 FUNÇÃO PRINCIPAL
# ═══════════════════════════════════════════════════════════════

def create_parser() -> argparse.ArgumentParser:
    """Cria o parser de argumentos"""
    parser = argparse.ArgumentParser(
        description="🔍 DNS Resolver - Obtenha IPs e informações de domínios",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos:
  %(prog)s google.com
  %(prog)s -d google.com -v
  %(prog)s -d google.com --full
  %(prog)s -d google.com -o resultado.json
  %(prog)s -f sites.txt --batch
        """
    )
    
    parser.add_argument(
        "domain", 
        nargs="?", 
        help="Domínio para consulta"
    )
    parser.add_argument(
        "-d", "--domain-arg", 
        dest="domain_flag",
        help="Domínio para consulta (alternativo)"
    )
    parser.add_argument(
        "-f", "--file", 
        type=Path,
        help="Arquivo com lista de domínios"
    )
    parser.add_argument(
        "-v", "--verbose", 
        action="store_true", 
        help="Modo detalhado"
    )
    parser.add_argument(
        "--full", 
        action="store_true", 
        help="Scan completo (WHOIS, GeoIP, Portas, SSL)"
    )
    parser.add_argument(
        "-o", "--output", 
        help="Salvar resultados em arquivo JSON"
    )
    parser.add_argument(
        "-t", "--timeout", 
        type=int, 
        default=5, 
        help="Timeout em segundos (padrão: 5)"
    )
    parser.add_argument(
        "--dns-server", 
        help="Usar servidor DNS específico"
    )
    parser.add_argument(
        "--no-ports", 
        action="store_true", 
        help="Não escanear portas (mais rápido)"
    )
    parser.add_argument(
        "--no-ssl", 
        action="store_true", 
        help="Não verificar SSL"
    )
    parser.add_argument(
        "--json", 
        action="store_true", 
        help="Output em formato JSON"
    )
    parser.add_argument(
        "--debug", 
        action="store_true", 
        help="Ativar modo debug"
    )
    
    return parser


def interactive_mode(resolver: DNSResolver) -> Optional[str]:
    """Modo interativo para obter domínio do usuário"""
    printer.warning("DNS Resolver - Digite um domínio ou use -h para ajuda")
    
    while True:
        try:
            user_input = input(f"\n{Fore.CYAN}Digite um domínio (ou 'sair'): {Style.RESET_ALL}").strip()
            
            if user_input.lower() in ("sair", "exit", "quit", "q"):
                printer.warning("Saindo...")
                return None
            
            if user_input:
                return user_input
                
        except (KeyboardInterrupt, EOFError):
            print()
            printer.warning("Operação cancelada.")
            return None


def process_single_domain(
    resolver: DNSResolver,
    domain: str,
    args: argparse.Namespace
) -> Optional[DNSResult | FullScanResult]:
    """Processa um único domínio"""
    domain = resolver.clean_domain(domain)
    printer.info(f"Resolvendo: {domain}")
    
    if args.full:
        result = resolver.full_scan(
            domain,
            include_ports=not args.no_ports,
            include_ssl=not args.no_ssl
        )
    elif args.dns_server:
        result = resolver.resolve_with_dns_server(domain, args.dns_server)
    else:
        result = resolver.resolve_all_ips(domain)
        
        # Se verbose, adiciona registros DNS
        if args.verbose:
            dns_result = resolver.resolve_with_dns_server(domain)
            result.mx_records = dns_result.mx_records
            result.ns_records = dns_result.ns_records
            result.txt_records = dns_result.txt_records
    
    return result


def process_file(
    resolver: DNSResolver,
    filepath: Path,
    args: argparse.Namespace
) -> dict[str, dict]:
    """Processa arquivo com múltiplos domínios"""
    if not filepath.exists():
        printer.error(f"Arquivo não encontrado: {filepath}")
        sys.exit(1)
    
    domains = [
        line.strip() 
        for line in filepath.read_text(encoding="utf-8").splitlines() 
        if line.strip() and not line.startswith("#")
    ]
    
    printer.info(f"Processando {len(domains)} domínios...")
    
    all_results = {}
    
    for domain in domains:
        domain = resolver.clean_domain(domain)
        printer.info(domain)
        
        try:
            result = resolver.resolve_all_ips(domain)
            resolver.print_results(result, args.verbose)
            all_results[domain] = result.to_dict()
            
            time.sleep(resolver.config.REQUEST_DELAY)
            
        except Exception as e:
            printer.error(f"Erro em {domain}: {e}")
            all_results[domain] = {"error": str(e)}
    
    return all_results


def main() -> int:
    """Função principal"""
    parser = create_parser()
    args = parser.parse_args()
    
    # Configura logging
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Determina o domínio
    domain = args.domain or args.domain_flag
    
    # Configura resolver
    config = Config()
    config.TIMEOUT = args.timeout
    
    with DNSResolver(config) as resolver:
        
        # Modo arquivo
        if args.file:
            all_results = process_file(resolver, args.file, args)
            
            # Salva resultados
            filename = f"batch_dns_{datetime.now():%Y%m%d_%H%M%S}.json"
            Path(filename).write_text(
                json.dumps(all_results, indent=2, ensure_ascii=False, default=str),
                encoding="utf-8"
            )
            printer.success(f"Resultados salvos em: {filename}")
            return 0
        
        # Modo interativo se não houver domínio
        if not domain:
            domain = interactive_mode(resolver)
            if not domain:
                return 0
        
        # Processa domínio único
        result = process_single_domain(resolver, domain, args)
        
        if result is None:
            return 1
        
        # Output
        if args.json:
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False, default=str))
        else:
            resolver.print_results(result, args.verbose or args.full)
        
        # Salva se solicitado
        if args.output:
            resolver.save_results(result, args.output)
        elif args.full:
            resolver.save_results(result)
    
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        printer.warning("Operação interrompida pelo usuário.")
        sys.exit(130)
    except Exception as e:
        printer.error(f"Erro inesperado: {e}")
        logger.exception("Erro fatal")
        sys.exit(1)