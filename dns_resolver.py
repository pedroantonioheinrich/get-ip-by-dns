#!/usr/bin/env python3
"""
DNS Resolver e IP Lookup Tool
Autor: Ethical Hacker
Descrição: Obtém informações de IP, localização e dados de rede para domínios
"""

import socket
import requests
import json
import concurrent.futures
import time
import argparse
import sys
from datetime import datetime
from urllib.parse import urlparse
import dns.resolver
import whois
import ipaddress
from colorama import init, Fore, Style

# Inicializa colorama para cores no terminal
init(autoreset=True)

class DNSResolver:
    def __init__(self):
        """Inicializa o resolvedor DNS com configurações padrão"""
        self.timeout = 5
        self.max_workers = 10
        self.results = {}
        
        # Headers para requisições HTTP
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        # Servidores DNS públicos alternativos
        self.dns_servers = [
            '8.8.8.8',      # Google
            '1.1.1.1',      # Cloudflare
            '8.8.4.4',      # Google secundário
            '1.0.0.1',      # Cloudflare secundário
            '9.9.9.9',      # Quad9
        ]
    
    def clean_domain(self, domain):
        """Limpa e formata o domínio"""
        domain = domain.strip()
        
        # Remove protocolo se presente
        if domain.startswith(('http://', 'https://')):
            parsed = urlparse(domain)
            domain = parsed.netloc or parsed.path
        
        # Remove barras e espaços
        domain = domain.split('/')[0]
        domain = domain.split('?')[0]
        
        # Remove www. se presente (opcional)
        if domain.startswith('www.'):
            domain = domain[4:]
        
        return domain.lower()
    
    def get_ip_simple(self, domain):
        """Método simples usando socket - IPv4"""
        try:
            ip = socket.gethostbyname(domain)
            return {'IPv4': ip}
        except socket.gaierror:
            return {'IPv4': None, 'error': 'Domínio não encontrado'}
        except Exception as e:
            return {'IPv4': None, 'error': str(e)}
    
    def get_ip_all(self, domain):
        """Obtém todos os endereços IP (IPv4 e IPv6)"""
        result = {
            'domain': domain,
            'IPv4': [],
            'IPv6': [],
            'timestamp': datetime.now().isoformat()
        }
        
        try:
            # Obtém informações de DNS usando socket
            info = socket.getaddrinfo(domain, None)
            
            for addr in info:
                ip = addr[4][0]
                
                # Classifica como IPv4 ou IPv6
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if isinstance(ip_obj, ipaddress.IPv4Address):
                        if ip not in result['IPv4']:
                            result['IPv4'].append(ip)
                    elif isinstance(ip_obj, ipaddress.IPv6Address):
                        if ip not in result['IPv6']:
                            result['IPv6'].append(ip)
                except ValueError:
                    continue
            
            return result
            
        except socket.gaierror:
            result['error'] = 'Domínio não encontrado'
            return result
        except Exception as e:
            result['error'] = str(e)
            return result
    
    def get_ip_with_dns(self, domain, dns_server='8.8.8.8'):
        """Usa um servidor DNS específico para resolução"""
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [socket.gethostbyname(dns_server)]
            resolver.timeout = self.timeout
            resolver.lifetime = self.timeout
            
            result = {
                'domain': domain,
                'dns_server': dns_server,
                'A_records': [],  # IPv4
                'AAAA_records': [],  # IPv6
                'CNAME': [],
                'MX': [],
                'TXT': []
            }
            
            # Registro A (IPv4)
            try:
                answers = resolver.resolve(domain, 'A')
                for rdata in answers:
                    result['A_records'].append(str(rdata))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                pass
            
            # Registro AAAA (IPv6)
            try:
                answers = resolver.resolve(domain, 'AAAA')
                for rdata in answers:
                    result['AAAA_records'].append(str(rdata))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                pass
            
            # Registro CNAME
            try:
                answers = resolver.resolve(domain, 'CNAME')
                for rdata in answers:
                    result['CNAME'].append(str(rdata))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                pass
            
            # Registro MX
            try:
                answers = resolver.resolve(domain, 'MX')
                for rdata in answers:
                    result['MX'].append({'priority': rdata.preference, 'server': str(rdata.exchange)})
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                pass
            
            # Registro TXT
            try:
                answers = resolver.resolve(domain, 'TXT')
                for rdata in answers:
                    result['TXT'].append(str(rdata))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout):
                pass
            
            return result
            
        except Exception as e:
            return {'domain': domain, 'error': str(e)}
    
    def check_dns_servers(self, domain):
        """Testa a resolução em múltiplos servidores DNS"""
        results = {}
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_dns = {executor.submit(self.get_ip_with_dns, domain, dns): dns for dns in self.dns_servers}
            
            for future in concurrent.futures.as_completed(future_to_dns):
                dns_server = future_to_dns[future]
                try:
                    results[dns_server] = future.result(timeout=self.timeout)
                except Exception as e:
                    results[dns_server] = {'error': str(e)}
        
        return results
    
    def get_ip_geolocation(self, ip_address):
        """Obtém informações de geolocalização para um IP"""
        if not ip_address or ip_address.startswith('127.') or ip_address == 'localhost':
            return {'error': 'IP local ou inválido'}
        
        services = [
            f'http://ip-api.com/json/{ip_address}',
            f'https://ipinfo.io/{ip_address}/json',
            f'https://freegeoip.app/json/{ip_address}'
        ]
        
        for service in services:
            try:
                response = requests.get(service, headers=self.headers, timeout=self.timeout)
                if response.status_code == 200:
                    data = response.json()
                    
                    # Padroniza os dados
                    result = {
                        'ip': ip_address,
                        'service': service.split('/')[2],
                        'data': data
                    }
                    
                    # Extrai informações comuns
                    if 'ip-api.com' in service:
                        result.update({
                            'country': data.get('country'),
                            'region': data.get('regionName'),
                            'city': data.get('city'),
                            'isp': data.get('isp'),
                            'lat': data.get('lat'),
                            'lon': data.get('lon')
                        })
                    elif 'ipinfo.io' in service:
                        result.update({
                            'country': data.get('country'),
                            'region': data.get('region'),
                            'city': data.get('city'),
                            'isp': data.get('org'),
                            'loc': data.get('loc')
                        })
                    
                    return result
            except:
                continue
        
        return {'error': 'Não foi possível obter geolocalização'}
    
    def get_whois_info(self, domain):
        """Obtém informações WHOIS do domínio"""
        try:
            w = whois.whois(domain)
            
            result = {
                'domain_name': w.domain_name,
                'registrar': w.registrar,
                'whois_server': w.whois_server,
                'creation_date': str(w.creation_date),
                'expiration_date': str(w.expiration_date),
                'updated_date': str(w.updated_date),
                'name_servers': w.name_servers,
                'status': w.status,
                'emails': w.emails,
                'org': w.org,
                'country': w.country
            }
            
            return result
        except Exception as e:
            return {'error': f'Erro WHOIS: {str(e)}'}
    
    def check_ports(self, ip, ports=None):
        """Verifica portas abertas no IP"""
        if not ports:
            ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 8080]
        
        open_ports = []
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    open_ports.append(port)
            except:
                pass
        
        return open_ports
    
    def reverse_dns_lookup(self, ip):
        """Faz lookup reverso de DNS (PTR)"""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except:
            return None
    
    def get_certificate_info(self, domain):
        """Obtém informações do certificado SSL/TLS"""
        import ssl
        import OpenSSL
        
        try:
            cert = ssl.get_server_certificate((domain, 443))
            x509 = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, cert)
            
            result = {
                'subject': dict(x509.get_subject().get_components()),
                'issuer': dict(x509.get_issuer().get_components()),
                'serial_number': x509.get_serial_number(),
                'version': x509.get_version(),
                'not_before': x509.get_notBefore().decode('utf-8'),
                'not_after': x509.get_notAfter().decode('utf-8'),
                'has_expired': x509.has_expired(),
                'signature_algorithm': x509.get_signature_algorithm().decode('utf-8')
            }
            
            return result
        except Exception as e:
            return {'error': f'Erro SSL: {str(e)}'}
    
    def print_results(self, results, verbose=False):
        """Imprime os resultados formatados"""
        if 'error' in results:
            print(f"{Fore.RED}Erro: {results['error']}{Style.RESET_ALL}")
            return
        
        domain = results.get('domain', 'Desconhecido')
        
        print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}INFORMAÇÕES DO DOMÍNIO:{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}Domínio:{Fore.WHITE} {domain}")
        print(f"{Fore.GREEN}Data/Hora:{Fore.WHITE} {results.get('timestamp', 'N/A')}")
        
        # IPv4
        ipv4_list = results.get('IPv4', [])
        if ipv4_list:
            print(f"\n{Fore.YELLOW}Endereços IPv4:{Style.RESET_ALL}")
            for i, ip in enumerate(ipv4_list, 1):
                print(f"  {i}. {Fore.GREEN}{ip}{Style.RESET_ALL}")
                
                # Geolocalização para o primeiro IP
                if i == 1 and verbose:
                    geo = self.get_ip_geolocation(ip)
                    if 'error' not in geo:
                        print(f"     {Fore.CYAN}Localização:{Fore.WHITE}")
                        print(f"       País: {geo.get('country', 'N/A')}")
                        print(f"       Região: {geo.get('region', 'N/A')}")
                        print(f"       Cidade: {geo.get('city', 'N/A')}")
                        print(f"       ISP: {geo.get('isp', 'N/A')}")
        
        # IPv6
        ipv6_list = results.get('IPv6', [])
        if ipv6_list:
            print(f"\n{Fore.YELLOW}Endereços IPv6:{Style.RESET_ALL}")
            for i, ip in enumerate(ipv6_list, 1):
                print(f"  {i}. {Fore.CYAN}{ip}{Style.RESET_ALL}")
        
        # Informações DNS detalhadas
        if verbose and ('A_records' in results or 'CNAME' in results):
            print(f"\n{Fore.YELLOW}REGISTROS DNS:{Style.RESET_ALL}")
            
            if results.get('A_records'):
                print(f"  {Fore.GREEN}A Records (IPv4):{Fore.WHITE}")
                for rec in results['A_records']:
                    print(f"    • {rec}")
            
            if results.get('AAAA_records'):
                print(f"  {Fore.GREEN}AAAA Records (IPv6):{Fore.WHITE}")
                for rec in results['AAAA_records']:
                    print(f"    • {rec}")
            
            if results.get('CNAME'):
                print(f"  {Fore.GREEN}CNAME Records:{Fore.WHITE}")
                for rec in results['CNAME']:
                    print(f"    • {rec}")
            
            if results.get('MX'):
                print(f"  {Fore.GREEN}MX Records:{Fore.WHITE}")
                for rec in results['MX']:
                    print(f"    • {rec['server']} (Prioridade: {rec['priority']})")
    
    def save_results(self, results, filename=None):
        """Salva os resultados em um arquivo"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"dns_results_{results.get('domain', 'unknown')}_{timestamp}.json"
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False, default=str)
        
        print(f"\n{Fore.GREEN}[✓] Resultados salvos em:{Fore.WHITE} {filename}")
        return filename

def main():
    """Função principal com interface de linha de comando"""
    parser = argparse.ArgumentParser(
        description='DNS Resolver - Obtenha IPs e informações de domínios',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Exemplos:
  %(prog)s google.com
  %(prog)s -d google.com -v
  %(prog)s -d google.com -a
  %(prog)s -d google.com -o resultado.json
  %(prog)s -f sites.txt
        '''
    )
    
    parser.add_argument('-d', '--domain', help='Domínio para consulta (ex: google.com)')
    parser.add_argument('-f', '--file', help='Arquivo com lista de domínios (um por linha)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Modo detalhado')
    parser.add_argument('-a', '--all', action='store_true', help='Todas as informações (WHOIS, GeoIP, etc.)')
    parser.add_argument('-o', '--output', help='Salvar resultados em arquivo JSON')
    parser.add_argument('-t', '--timeout', type=int, default=5, help='Timeout em segundos')
    parser.add_argument('--dns-server', help='Usar servidor DNS específico (ex: 8.8.8.8)')
    
    args = parser.parse_args()
    
    # Verifica se pelo menos um argumento foi fornecido
    if not args.domain and not args.file:
        print(f"{Fore.YELLOW}DNS Resolver - Digite um domínio ou use -h para ajuda{Style.RESET_ALL}")
        
        # Modo interativo
        while True:
            try:
                user_input = input(f"\n{Fore.CYAN}Digite um domínio (ou 'sair'):{Fore.WHITE} ").strip()
                
                if user_input.lower() in ['sair', 'exit', 'quit', 'q']:
                    print(f"{Fore.YELLOW}Saindo...{Style.RESET_ALL}")
                    break
                
                if user_input:
                    args.domain = user_input
                    break
            except KeyboardInterrupt:
                print(f"\n{Fore.YELLOW}Operação cancelada pelo usuário.{Style.RESET_ALL}")
                sys.exit(0)
    
    # Cria o resolvedor
    resolver = DNSResolver()
    resolver.timeout = args.timeout
    
    # Processa domínio único
    if args.domain:
        domain = resolver.clean_domain(args.domain)
        
        print(f"\n{Fore.CYAN}[*] Resolvendo: {Fore.WHITE}{domain}{Style.RESET_ALL}")
        
        # Resolução básica
        results = resolver.get_ip_all(domain)
        
        # Resolução com DNS específico se solicitado
        if args.dns_server:
            dns_results = resolver.get_ip_with_dns(domain, args.dns_server)
            results.update(dns_results)
        elif args.all or args.verbose:
            dns_results = resolver.get_ip_with_dns(domain)
            results.update(dns_results)
        
        # Informações adicionais se solicitado
        if args.all:
            print(f"{Fore.CYAN}[*] Coletando informações completas...{Style.RESET_ALL}")
            
            # WHOIS
            whois_info = resolver.get_whois_info(domain)
            results['whois'] = whois_info
            
            # Geolocalização para o primeiro IP
            if results.get('IPv4'):
                ip = results['IPv4'][0]
                geo = resolver.get_ip_geolocation(ip)
                results['geolocation'] = geo
            
            # Portas abertas
            if results.get('IPv4'):
                ip = results['IPv4'][0]
                open_ports = resolver.check_ports(ip)
                results['open_ports'] = open_ports
            
            # Reverse DNS
            if results.get('IPv4'):
                ip = results['IPv4'][0]
                reverse_dns = resolver.reverse_dns_lookup(ip)
                results['reverse_dns'] = reverse_dns
        
        # Imprime resultados
        resolver.print_results(results, args.verbose or args.all)
        
        # Salva resultados se solicitado
        if args.output:
            resolver.save_results(results, args.output)
        elif args.all or args.verbose:
            resolver.save_results(results)
    
    # Processa arquivo com múltiplos domínios
    elif args.file:
        try:
            with open(args.file, 'r', encoding='utf-8') as f:
                domains = [line.strip() for line in f if line.strip()]
            
            print(f"{Fore.CYAN}[*] Processando {len(domains)} domínios...{Style.RESET_ALL}")
            
            all_results = {}
            
            for domain in domains:
                domain = resolver.clean_domain(domain)
                print(f"\n{Fore.CYAN}[*] {domain}{Style.RESET_ALL}")
                
                try:
                    results = resolver.get_ip_all(domain)
                    resolver.print_results(results, args.verbose)
                    all_results[domain] = results
                    
                    time.sleep(0.5)  # Delay para não sobrecarregar
                    
                except Exception as e:
                    print(f"{Fore.RED}Erro: {e}{Style.RESET_ALL}")
            
            # Salva todos os resultados
            if all_results:
                filename = f"batch_dns_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(all_results, f, indent=2, ensure_ascii=False, default=str)
                print(f"\n{Fore.GREEN}[✓] Todos os resultados salvos em:{Fore.WHITE} {filename}")
        
        except FileNotFoundError:
            print(f"{Fore.RED}[!] Arquivo não encontrado: {args.file}{Style.RESET_ALL}")
            sys.exit(1)
        except Exception as e:
            print(f"{Fore.RED}[!] Erro ao processar arquivo: {e}{Style.RESET_ALL}")
            sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Operação interrompida pelo usuário.{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"{Fore.RED}[!] Erro inesperado: {e}{Style.RESET_ALL}")
        sys.exit(1)