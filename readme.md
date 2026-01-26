<div align="center">

# 🔍 DNS Resolver Pro

### Ferramenta Completa de Análise DNS e IP Lookup

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![CustomTkinter](https://img.shields.io/badge/CustomTkinter-GUI-00C7B7?style=for-the-badge)
![License](https://img.shields.io/badge/License-Educational-red?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-3.0.0-blue?style=for-the-badge)

<p align="center">
  <strong>Interface Gráfica moderna + CLI poderoso para análise de domínios</strong>
</p>

[✨ Features](#-features) •
[🚀 Instalação](#-instalação) •
[📖 Uso](#-uso) •
[📸 Screenshots](#-screenshots) •
[⚠️ Aviso Legal](#%EF%B8%8F-aviso-legal)

---

</div>

## 📋 Índice

- [Visão Geral](#-visão-geral)
- [Features](#-features)
- [Instalação](#-instalação)
- [Uso - Interface Gráfica](#-uso---interface-gráfica-gui)
- [Uso - Linha de Comando](#-uso---linha-de-comando-cli)
- [Screenshots](#-screenshots)
- [Arquitetura](#-arquitetura)
- [Aviso Legal](#%EF%B8%8F-aviso-legal)
- [Contribuição](#-contribuição)
- [Changelog](#-changelog)

---

## 🎯 Visão Geral

O **DNS Resolver Pro** é uma ferramenta profissional para análise completa de domínios e endereços IP. Desenvolvida para estudantes e profissionais de Ethical Hacking, oferece duas interfaces:

| Interface | Descrição |
|-----------|-----------|
| 🖥️ **GUI** | Interface gráfica moderna com CustomTkinter |
| ⌨️ **CLI** | Linha de comando para automação e scripts |

### Por que usar?
✅ Interface elegante e minimalista
✅ Scan completo em um clique
✅ Exportação para JSON
✅ Tema claro/escuro
✅ Código 100% Python
✅ Open Source

text


---

## ✨ Features

<table>
<tr>
<td width="50%">

### 🌐 Resolução DNS
- Registros A (IPv4)
- Registros AAAA (IPv6)
- Registros MX (Email)
- Registros NS (Name Servers)
- Registros TXT
- Registros CNAME
- Múltiplos servidores DNS

</td>
<td width="50%">

### 🌍 Geolocalização
- País, Região, Cidade
- Coordenadas (Lat/Lon)
- ISP / Provedor
- Múltiplas APIs de backup

</td>
</tr>
<tr>
<td>

### 📋 WHOIS
- Data de criação
- Data de expiração
- Registrar
- Name Servers
- Status do domínio
- Informações de contato

</td>
<td>

### 🔒 Segurança
- Certificado SSL/TLS
- Validade do certificado
- Scan de portas abertas
- Reverse DNS Lookup

</td>
</tr>
</table>

### Portas Escaneadas
21 (FTP) • 22 (SSH) • 23 (Telnet) • 25 (SMTP) • 53 (DNS)
80 (HTTP) • 110 (POP3) • 143 (IMAP) • 443 (HTTPS)
465 (SMTPS) • 587 (Submission) • 993 (IMAPS) • 995 (POP3S)
3306 (MySQL) • 3389 (RDP) • 8080 (HTTP-Alt) • 8443 (HTTPS-Alt)

text


---

## 🚀 Instalação

### Pré-requisitos

- Python 3.8 ou superior
- pip (gerenciador de pacotes)
- Conexão com internet

### Instalação Rápida

```bash
# Clone o repositório
git clone https://github.com/seu-usuario/dns-resolver-pro.git
cd dns-resolver-pro

# Instale as dependências
pip install -r requirements.txt
📦 requirements.txt
text

customtkinter>=5.2.0
dnspython>=2.4.0
python-whois>=0.8.0
requests>=2.31.0
colorama>=0.4.6
pyopenssl>=23.0.0
Instalação com Ambiente Virtual (Recomendado)
Bash

# Crie o ambiente virtual
python -m venv venv

# Ative o ambiente
# Linux/Mac:
source venv/bin/activate

# Windows:
venv\Scripts\activate

# Instale as dependências
pip install -r requirements.txt
Verificar Instalação
Bash

python -c "import customtkinter, dns.resolver, whois, requests; print('✅ Pronto!')"
🖥️ Uso - Interface Gráfica (GUI)
Iniciar a Interface
Bash

python dns_resolver_gui.py
Funcionalidades da GUI
Recurso	Descrição
🚀 Scan Completo	DNS + WHOIS + GeoIP + Portas + SSL
⚡ Scan Rápido	Apenas resolução DNS
💾 Salvar JSON	Exporta resultados formatados
📂 Abrir JSON	Visualiza scans anteriores
🌙 Tema Dark/Light	Alternância de tema
❌ Cancelar Scan	Interrompe operação em andamento
Navegação
text

┌─────────────────────────────────────────────┐
│  🔍 DNS Resolver Pro                        │
├─────────────┬───────────────────────────────┤
│             │                               │
│  🏠 Início  │   [Área de Conteúdo]         │
│  📖 Ajuda   │                               │
│  ⚙️ Config  │                               │
│             │                               │
├─────────────┴───────────────────────────────┤
│  Status: ✅ Pronto         [████████████]   │
└─────────────────────────────────────────────┘
Opções de Scan
 Scan de Portas - Verifica portas abertas
 Verificar SSL - Informações do certificado
 WHOIS - Dados de registro do domínio
⌨️ Uso - Linha de Comando (CLI)
Sintaxe
Bash

python dns_resolver.py [OPÇÕES] [DOMÍNIO]
Opções Disponíveis
Opção	Atalho	Descrição
--domain	-d	Domínio para análise
--file	-f	Arquivo com lista de domínios
--verbose	-v	Modo detalhado
--full		Scan completo
--output	-o	Salvar em JSON
--timeout	-t	Timeout em segundos
--dns-server		Servidor DNS específico
--no-ports		Pular scan de portas
--no-ssl		Pular verificação SSL
--json		Output em JSON
--debug		Modo debug
--help	-h	Mostrar ajuda
Exemplos de Uso
Bash

# Consulta básica
python dns_resolver.py google.com

# Scan completo com output JSON
python dns_resolver.py -d google.com --full -o resultado.json

# Modo detalhado
python dns_resolver.py -d github.com -v

# Scan rápido (sem portas)
python dns_resolver.py -d example.com --no-ports --no-ssl

# Múltiplos domínios
python dns_resolver.py -f dominios.txt

# DNS específico
python dns_resolver.py -d cloudflare.com --dns-server 1.1.1.1

# Output JSON no terminal
python dns_resolver.py -d python.org --json
Exemplo de Saída
text

════════════════════════════════════════════════════════════
INFORMAÇÕES DO DOMÍNIO
════════════════════════════════════════════════════════════
Domínio: google.com
Data/Hora: 2024-01-21T10:30:45.123456
Servidor DNS: 8.8.8.8

Endereços IPv4:
  1. 142.250.79.46

Endereços IPv6:
  1. 2607:f8b0:4009:815::200e

Registros MX:
  • smtp.google.com (prioridade: 10)

Geolocalização:
  País: United States
  Região: California
  Cidade: Mountain View
  ISP: Google LLC

Portas Abertas:
  80, 443

Certificado SSL:
  CN: *.google.com
  Emissor: Google Trust Services
  Status: ✓ Válido

[✓] Resultados salvos em: dns_scan_google.com_20240121_103045.json

📸 Screenshots
Interface Principal
text

┌─────────────────────────────────────────────────────────────────┐
│  🔍 DNS Resolver Pro                                    [─][□][×]│
├──────────────┬──────────────────────────────────────────────────┤
│              │                                                  │
│  🔍          │            🔍 DNS Resolver                       │
│  DNS Resolver│   Obtenha informações detalhadas sobre           │
│  v3.0.0      │   qualquer domínio                               │
│              │                                                  │
│  ───────────│  ┌──────────────────────────────────────────────┐│
│              │  │  google.com                                  ││
│  🏠 Início   │  └──────────────────────────────────────────────┘│
│  📖 Ajuda    │                                                  │
│  ⚙️ Config   │  ☑ Scan de Portas  ☑ SSL  ☑ WHOIS              │
│              │                                                  │
│              │  [ 🚀 Scan Completo ]  [ ⚡ Scan Rápido ]        │
│              │                                                  │
├──────────────┴──────────────────────────────────────────────────┤
│  ✅ Pronto                                      [░░░░░░░░░░]   │
└─────────────────────────────────────────────────────────────────┘
Resultados do Scan
text

┌─────────────────────────────────────────────────────────────────┐
│  📋 Resultados                                                  │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─ 🌐 Informações DNS ───────────────────────────────────────┐ │
│  │  Domínio: google.com                                       │ │
│  │  Servidor DNS: 8.8.8.8                                     │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                                                 │
│  ┌─ 📡 Endereços IPv4 ────────────────────────────────────────┐ │
│  │  • 142.250.79.46                                           │ │
│  │  • 142.250.79.47                                           │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                                                 │
│  ┌─ 🌍 Geolocalização ────────────────────────────────────────┐ │
│  │  País: United States                                       │ │
│  │  Cidade: Mountain View                                     │ │
│  │  ISP: Google LLC                                           │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                                                 │
│  ┌─ 🔒 Certificado SSL ───────────────────────────────────────┐ │
│  │  CN: *.google.com                                          │ │
│  │  Status: ✅ Válido                                         │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
🏗️ Arquitetura
Estrutura do Projeto
text

dns-resolver-pro/
├── 📄 dns_resolver_gui.py    # Interface gráfica (GUI)
├── 📄 dns_resolver.py        # Linha de comando (CLI)
├── 📄 requirements.txt       # Dependências
├── 📄 README.md              # Documentação
├── 📄 LICENSE                # Licença
└── 📁 results/               # Resultados salvos
    └── 📄 *.json
Diagrama de Classes
text

┌─────────────────┐     ┌─────────────────┐
│     Config      │     │   DNSResult     │
├─────────────────┤     ├─────────────────┤
│ TIMEOUT         │     │ domain          │
│ DNS_SERVERS     │     │ ipv4[]          │
│ COMMON_PORTS    │     │ ipv6[]          │
└────────┬────────┘     │ mx_records[]    │
         │              └─────────────────┘
         ▼
┌─────────────────┐     ┌─────────────────┐
│   DNSResolver   │────▶│ FullScanResult  │
├─────────────────┤     ├─────────────────┤
│ resolve_all_ips │     │ dns_result      │
│ get_whois       │     │ whois_info      │
│ get_geolocation │     │ geolocation     │
│ scan_ports      │     │ open_ports[]    │
│ get_ssl_info    │     │ ssl_info        │
│ full_scan       │     └─────────────────┘
└─────────────────┘
         │
         ▼
┌─────────────────┐
│ DNSResolverApp  │  (GUI)
├─────────────────┤
│ HomePage        │
│ HelpPage        │
│ SettingsPage    │
│ StatusBar       │
└─────────────────┘
Fluxo de Dados
text

┌──────────┐    ┌─────────────┐    ┌────────────┐    ┌──────────┐
│  Input   │───▶│  Resolver   │───▶│  Results   │───▶│  Output  │
│ (Domain) │    │  (Process)  │    │ (Data)     │    │ (JSON/UI)│
└──────────┘    └─────────────┘    └────────────┘    └──────────┘
                      │
                      ▼
            ┌─────────────────┐
            │   APIs Externas │
            ├─────────────────┤
            │ • DNS Servers   │
            │ • GeoIP APIs    │
            │ • WHOIS Servers │
            └─────────────────┘
⚙️ Configurações
Servidores DNS Disponíveis
Servidor	Provedor	IP
Google Primary	Google	8.8.8.8
Google Secondary	Google	8.8.4.4
Cloudflare Primary	Cloudflare	1.1.1.1
Cloudflare Secondary	Cloudflare	1.0.0.1
Quad9	Quad9	9.9.9.9
OpenDNS	Cisco	208.67.222.222
Configurações Padrão
Python

TIMEOUT = 5              # segundos
MAX_WORKERS = 10         # threads simultâneas
PORT_SCAN_TIMEOUT = 1.0  # segundos por porta
REQUEST_DELAY = 0.5      # delay entre requests
🔧 Troubleshooting
Problemas Comuns
<details> <summary><b>❌ ModuleNotFoundError</b></summary>
Bash

# Instale a dependência faltante
pip install nome_do_modulo

# Ou reinstale todas
pip install -r requirements.txt --force-reinstall
</details><details> <summary><b>❌ Timeout em consultas</b></summary>
Bash

# Aumente o timeout
python dns_resolver.py -d exemplo.com -t 30
</details><details> <summary><b>❌ Domínio não encontrado</b></summary>
Verifique a conexão com internet
Confirme a grafia do domínio
Tente outro servidor DNS: --dns-server 1.1.1.1
</details><details> <summary><b>❌ Erro de SSL/OpenSSL</b></summary>
Bash

# Instale/reinstale pyopenssl
pip install pyopenssl --upgrade
</details><details> <summary><b>❌ GUI não abre (Linux)</b></summary>
Bash

# Instale dependências do Tkinter
sudo apt-get install python3-tk
</details>
⚠️ Aviso Legal
<div align="center">
⚡ USO EXCLUSIVAMENTE EDUCACIONAL ⚡
</div>
✅ PERMITIDO
Educação em segurança cibernética
Testes em ambientes próprios/autorizados
Laboratórios de Ethical Hacking
Pesquisa acadêmica
❌ PROIBIDO
Testar sistemas sem autorização
Atividades ilegais ou maliciosas
Coleta não autorizada de dados
Causar danos a terceiros
⚠️ IMPORTANTE: O uso indevido pode resultar em consequências legais. Sempre obtenha permissão por escrito antes de testar sistemas de terceiros.

🤝 Contribuição
Como Contribuir
Fork o repositório
Crie uma branch: git checkout -b feature/MinhaFeature
Commit: git commit -m 'Adiciona nova feature'
Push: git push origin feature/MinhaFeature
Abra um Pull Request
Roadmap
 Interface gráfica (GUI)
 Tema claro/escuro
 Exportação JSON
 Suporte a proxies
 Histórico de scans
 Gráficos e visualizações
 Integração com APIs de threat intelligence
 Versão web
📜 Changelog
v3.0.0 (2024)
✨ Nova interface gráfica com CustomTkinter
✨ Tema claro/escuro
✨ Sistema de páginas (Home, Ajuda, Config)
✨ Barra de progresso
✨ Cancelamento de scan
✨ Visualizador de JSON integrado
🔧 Refatoração completa do código
🔧 Dataclasses para estruturar dados
🔧 Type hints completos
🔧 Logging estruturado
v2.0.0 (2024)
✨ Arquitetura modular
✨ Suporte a múltiplos DNS
✨ Cache de geolocalização
🔧 Melhorias de performance
v1.0.0 (2023)
🎉 Lançamento inicial
✨ Resolução DNS básica
✨ Geolocalização
✨ WHOIS
📞 Suporte
📧 Issues: GitHub Issues
📖 Wiki: Documentação
📄 Licença
text

MIT License

Copyright (c) 2024 DNS Resolver Pro

Este software é fornecido "COMO ESTÁ" para fins educacionais.
O autor não se responsabiliza por uso indevido.
<div align="center">
⭐ Se este projeto foi útil, deixe uma estrela!
Feito com ❤️ para a comunidade de Ethical Hacking

⬆ Voltar ao topo

</div> ```
