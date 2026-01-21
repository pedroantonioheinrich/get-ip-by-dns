# DNS Resolver & IP Lookup Tool

<div align="center">

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-Educational-red)
![Security](https://img.shields.io/badge/security-Ethical%20Hacking-green)

**Ferramenta completa para obtenção de informações de rede, DNS e geolocalização**

[Funcionalidades](#-funcionalidades) • [Instalação](#-instalação) • [Uso](#-uso) • [Exemplos](#-exemplos)

</div>

## 📋 Índice
- [Visão Geral](#-visão-geral)
- [Funcionalidades](#-funcionalidades)
- [Instalação](#-instalação)
- [Uso](#-uso)
- [Exemplos](#-exemplos)
- [Funcionalidades Avançadas](#-funcionalidades-avançadas)
- [Aviso Legal](#-aviso-legal)
- [Suporte](#-suporte)

## 🎯 Visão Geral

O **DNS Resolver & IP Lookup Tool** é uma ferramenta desenvolvida em Python para análise completa de domínios e endereços IP. Criada para fins educacionais em Ethical Hacking, permite coletar informações cruciais durante a fase de reconhecimento em testes de penetração.

**Características principais:**
- Resolução DNS completa (IPv4/IPv6)
- Geolocalização de IPs
- Informações WHOIS de domínios
- Verificação de portas abertas
- Lookup reverso de DNS
- Exportação de resultados em JSON

## ✨ Funcionalidades

### 🔍 Resolução DNS
- **Registros A/AAAA**: Resolução IPv4 e IPv6
- **MX Records**: Servidores de email
- **CNAME Records**: Aliases de domínio
- **TXT Records**: Informações textuais
- **Múltiplos DNS**: Testa contra vários servidores públicos

### 🌍 Geolocalização
- Localização por país, cidade, região
- Informações de ISP (Provedor de Internet)
- Coordenadas geográficas (latitude/longitude)

### 📊 Informações de Domínio
- **WHOIS**: Data de criação, expiração, registrante
- **Certificado SSL**: Validade e informações TLS
- **Reverse DNS**: Hostname associado ao IP

### 🔐 Verificação de Segurança
- **Port Scanning**: Verificação de portas abertas
- **DNS Testing**: Comparação entre servidores DNS
- **API Integration**: Múltiplos serviços de geolocalização

## 🚀 Instalação

### Pré-requisitos
- Python 3.8 ou superior
- pip (gerenciador de pacotes Python)

### Instalação das Dependências

```bash
# Instale todas as dependências necessárias
pip install dnspython python-whois pyOpenSSL colorama requests
```

### Instalação Alternativa (Ambiente Virtual)

```bash
# 1. Crie um ambiente virtual
python -m venv venv

# 2. Ative o ambiente
# Linux/Mac:
source venv/bin/activate
# Windows:
venv\Scripts\activate

# 3. Instale as dependências
pip install dnspython python-whois pyOpenSSL colorama requests
```

### Verificação da Instalação

```bash
# Verifique se todas as dependências estão instaladas
python -c "import dns.resolver, whois, OpenSSL, colorama, requests; print('✅ Todas as dependências instaladas!')"
```

## 📖 Uso

### Estrutura de Comandos

```
python dns_resolver.py [OPÇÕES] [DOMÍNIO]
```

### Modos de Operação

#### 1. **Modo Interativo** (sem argumentos)
```bash
python dns_resolver.py
```
O script pedirá um domínio para análise.

#### 2. **Modo Linha de Comando**
```bash
python dns_resolver.py [opções] domínio
```

#### 3. **Modo em Lote**
```bash
python dns_resolver.py -f arquivo.txt
```

### Opções de Linha de Comando

| Opção | Atalho | Descrição | Exemplo |
|-------|---------|-----------|---------|
| `--domain` | `-d` | Domínio para análise | `-d google.com` |
| `--file` | `-f` | Arquivo com lista de domínios | `-f sites.txt` |
| `--verbose` | `-v` | Modo detalhado | `-v` |
| `--all` | `-a` | Todas as informações | `-a` |
| `--output` | `-o` | Salvar em arquivo JSON | `-o resultado.json` |
| `--timeout` | `-t` | Timeout em segundos | `-t 10` |
| `--dns-server` | | Servidor DNS específico | `--dns-server 1.1.1.1` |
| `--help` | `-h` | Mostrar ajuda | `-h` |

## 🎯 Exemplos

### Exemplo 1: Consulta Básica
```bash
python dns_resolver.py google.com
```
**Saída:**
```
============================================================
INFORMAÇÕES DO DOMÍNIO:
============================================================
Domínio: google.com
Data/Hora: 2024-01-21T10:30:45.123456

Endereços IPv4:
  1. 142.250.78.206

Endereços IPv6:
  1. 2607:f8b0:4009:815::200e
```

### Exemplo 2: Modo Detalhado com Geolocalização
```bash
python dns_resolver.py -d google.com -v
```
**Saída incluirá:**
- Geolocalização do IP principal
- Registros DNS detalhados
- Informações de ISP

### Exemplo 3: Todas as Informações
```bash
python dns_resolver.py -d google.com -a -o resultado.json
```
Coleta tudo:
- WHOIS completo
- Geolocalização
- Portas abertas
- Reverse DNS
- Salva em JSON

### Exemplo 4: Múltiplos Domínios
```bash
# Crie um arquivo sites.txt
echo -e "google.com\ngithub.com\npython.org" > sites.txt

# Execute
python dns_resolver.py -f sites.txt -v
```

### Exemplo 5: DNS Server Específico
```bash
python dns_resolver.py -d google.com --dns-server 9.9.9.9
```

## 🔧 Funcionalidades Avançadas

### 1. **Verificação de Portas**
A ferramenta verifica automaticamente portas comuns quando usado o modo `--all`:
- **Web**: 80, 443, 8080, 8443
- **Email**: 25, 110, 143, 465, 587, 993, 995
- **Banco de Dados**: 3306
- **SSH/Telnet**: 22, 23
- **Outras**: 21 (FTP), 53 (DNS), 3389 (RDP)

### 2. **Geolocalização com Múltiplos Serviços**
O script tenta três serviços diferentes para garantir a melhor informação:
1. **ip-api.com** (primário)
2. **ipinfo.io** (alternativo)
3. **freegeoip.app** (backup)

### 3. **WHOIS Completo**
Informações coletadas:
- Registrante e contatos
- Datas de criação e expiração
- Servidores de nome
- Status do domínio

### 4. **Suporte a IPv6**
- Resolução completa de IPv6
- Separação clara entre IPv4 e IPv6
- Análise de registros AAAA

### 5. **Exportação para JSON**
```json
{
  "domain": "google.com",
  "IPv4": ["142.250.78.206"],
  "IPv6": ["2607:f8b0:4009:815::200e"],
  "geolocation": {
    "country": "United States",
    "city": "Mountain View",
    "isp": "Google LLC"
  },
  "whois": {
    "creation_date": "1997-09-15",
    "expiration_date": "2028-09-14"
  }
}
```

## 📊 Exemplo de Saída Completa

```
============================================================
INFORMAÇÕES DO DOMÍNIO:
============================================================
Domínio: google.com
Data/Hora: 2024-01-21T10:30:45.123456

Endereços IPv4:
  1. 142.250.78.206
     Localização:
       País: United States
       Região: California
       Cidade: Mountain View
       ISP: Google LLC

Endereços IPv6:
  1. 2607:f8b0:4009:815::200e

REGISTROS DNS:
  A Records (IPv4):
    • 142.250.78.206
  AAAA Records (IPv6):
    • 2607:f8b0:4009:815::200e
  MX Records:
    • alt1.aspmx.l.google.com (Prioridade: 5)
    • alt2.aspmx.l.google.com (Prioridade: 5)

[✓] Resultados salvos em: dns_results_google.com_20240121_103045.json
```

## ⚙️ Configuração Avançada

### Servidores DNS Suportados
A ferramenta usa por padrão:
- `8.8.8.8` (Google)
- `1.1.1.1` (Cloudflare)
- `9.9.9.9` (Quad9)
- `8.8.4.4` (Google secundário)
- `1.0.0.1` (Cloudflare secundário)

### Timeout Configurável
```bash
# Aumente o timeout para redes lentas
python dns_resolver.py -d exemplo.com -t 30

# Reduza para testes rápidos
python dns_resolver.py -d exemplo.com -t 2
```

### Modo Verboso vs Normal
- **Normal**: Apenas informações essenciais
- **Verboso (-v)**: Detalhes completos, geolocalização, registros DNS
- **All (-a)**: Tudo + WHOIS + portas + reverse DNS

## 🎓 Casos de Uso Educacionais

### 1. **Reconhecimento Inicial**
```bash
# Primeira fase de um teste de penetração
python dns_resolver.py -d alvo.com -a -o reconhecimento.json
```

### 2. **Análise Comparativa**
```bash
# Comparar resolução entre diferentes DNS
python dns_resolver.py -d alvo.com --dns-server 8.8.8.8
python dns_resolver.py -d alvo.com --dns-server 1.1.1.1
```

### 3. **Inventário de Rede**
```bash
# Analisar múltiplos domínios de uma organização
python dns_resolver.py -f dominios_empresa.txt
```

### 4. **Validação de Configurações**
```bash
# Verificar se todas as portas necessárias estão abertas
python dns_resolver.py -d meuservidor.com -a
```

## ⚠️ Aviso Legal

### ❗ USO APENAS PARA FINS EDUCACIONAIS

Esta ferramenta é desenvolvida **EXCLUSIVAMENTE** para:
- ✅ Educação em segurança cibernética
- ✅ Testes em ambientes controlados
- ✅ Sistemas onde você tem **permissão escrita** para testar
- ✅ Aprendizado em cursos de Ethical Hacking

### 🚫 PROIBIDO USAR PARA:
- ❌ Testar sistemas sem autorização
- ❌ Acessar dados não autorizados
- ❌ Causar danos ou interrupções
- ❌ Qualquer atividade ilegal

### 📜 Responsabilidade
O desenvolvedor não se responsabiliza pelo uso indevido desta ferramenta. O uso não autorizado pode resultar em:
- Violação de leis locais e federais
- Ações civis e criminais
- Danos à infraestrutura de terceiros

**SEMPRE obtenha permissão por escrito antes de testar qualquer sistema que não seja seu.**

## 🔍 Troubleshooting

### Problemas Comuns

#### 1. **Erro: ModuleNotFoundError**
```bash
# Instale as dependências faltantes
pip install nome_do_modulo
```

#### 2. **Timeout Excessivo**
```bash
# Aumente o timeout
python dns_resolver.py -d exemplo.com -t 30
```

#### 3. **Domínio Não Encontrado**
- Verifique a conexão com a internet
- Confira se o domínio está escrito corretamente
- Teste com outro servidor DNS: `--dns-server 1.1.1.1`

#### 4. **Erro de SSL**
- O script ignora erros de SSL por padrão
- Para ambientes de produção, configure certificados válidos

### Debug Avançado
```bash
# Execute com modo debug
python -d dns_resolver.py -d exemplo.com

# Ou adicione prints de debug no código
import traceback
try:
    # seu código
except Exception as e:
    traceback.print_exc()
```

## 🤝 Contribuição

### Como Contribuir
1. Faça um Fork do projeto
2. Crie uma Branch (`git checkout -b feature/NovaFuncionalidade`)
3. Commit suas mudanças (`git commit -m 'Adiciona nova funcionalidade'`)
4. Push para a Branch (`git push origin feature/NovaFuncionalidade`)
5. Abra um Pull Request

### Melhorias Planejadas
- [ ] Suporte a proxies
- [ ] Interface gráfica (GUI)
- [ ] Análise de histórico DNS
- [ ] Integração com APIs de ameaça
- [ ] Cache de resultados
- [ ] Suporte a mais tipos de registro DNS

## 📚 Recursos de Aprendizado

### Para Estudantes de Ethical Hacking
1. **OWASP Testing Guide**: https://owasp.org/www-project-web-security-testing-guide/
2. **Nmap Documentation**: https://nmap.org/docs.html
3. **DNS Security Resources**: https://www.dnssec.net/

### Laboratórios para Prática
- **TryHackMe**: https://tryhackme.com/
- **HackTheBox**: https://www.hackthebox.com/
- **PentesterLab**: https://pentesterlab.com/

## 📞 Suporte

### Reportando Problemas
1. Verifique se o problema já foi reportado
2. Use o template de issue
3. Inclua:
   - Comando exato executado
   - Mensagem de erro completa
   - Versão do Python e pacotes

### Comunidade
- Participe de fóruns de segurança
- Junte-se a comunidades de Ethical Hacking
- Compartilhe conhecimento (de forma ética)

## 📄 Licença

### Uso Educacional
```
Copyright (c) 2024 Estudante de Ethical Hacking

Este software é fornecido "COMO ESTÁ", sem garantias de qualquer tipo.
Destina-se exclusivamente a fins educacionais e de aprendizado.

É proibida a redistribuição para fins comerciais.
É proibido o uso para atividades ilegais.

O autor não se responsabiliza por qualquer uso inadequado deste software.
```

### Mantenha os Créditos
Por favor, mantenha os avisos de copyright e este README intactos ao compartilhar ou modificar o código.

---

**Última Atualização**: Janeiro 2026  
**Autor**: Estudante de Ethical Hacking  
**Versão**: 1.0.0  

> "O conhecimento em segurança deve ser usado para proteger, nunca para atacar sem autorização."

---

<div align="center">
  
**⚡ Dica Rápida**: Comece com `python dns_resolver.py -h` para ver todas as opções!

</div>