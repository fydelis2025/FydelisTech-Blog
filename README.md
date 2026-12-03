# 📄 README — FydelisTechOS Blog

> 
> 🚀 **Base de Conhecimento Técnico — Desenvolvimento de Sistemas, Segurança e Programação**

---

## 📌 Sobre o Projeto

O **FydelisTechOS Blog** é uma plataforma de publicação técnica dedicada ao compartilhamento de conhecimentos sobre desenvolvimento de sistemas operacionais, programação de baixo nível, cibersegurança e engenharia de software.

🌐 **Acesso ao site:** [https://fydelistech-blog.fly.dev/](https://fydelistech-blog.fly.dev/)

---

## 📂 Conteúdo Disponível

Tabela

| Categoria | Descrição |
| --- | --- |
| 🖥️ **Kernel & Assembly** | Desenvolvimento x86_64, NASM, inicialização UEFI/Legacy, FydelTerm |
| 🔐 **Cibersegurança** | Dorking, scanners de porta, ferramentas de pentest em Rust |
| 💻 **Programação** | Tutoriais de Rust, boas práticas, comparação código humano vs IA |
| 💡 **Dicas & Tutoriais** | Resolução de problemas, vulnerabilidades, dicas de tecnologia |

---

## 🛠️ Tecnologias

- **Backend:** Flask (Python)
- **Hospedagem:** Fly.io — sempre ativo, sem hibernação
- **Banco de Dados:** Externo configurável via variável `DATABASE_URL`
- **Segurança:** Variáveis sensíveis armazenadas como Secrets no Fly.io
- **SEO & Redes:** Tags Open Graph para compartilhamento em redes sociais

---

## 🚀 Deploy Local

```
# Clone o repositório
git clone <seu-repositorio>
cd <seu-projeto>

# Instale as dependências
pip install -r requirements.txt

# Configure as variáveis de ambiente
export DATABASE_URL="sua-url-do-banco"
export SECRET_KEY="sua-chave-secreta"

# Execute
gunicorn --bind 0.0.0.0:8000 app:app
```

---

## 📦 Deploy no Fly.io

```
# Faça login
fly auth login

# Inicialize o projeto
fly launch

# Configure as variáveis secretas
fly secrets set DATABASE_URL="postgres://usuario:senha@host:5432/banco"
fly secrets set SECRET_KEY="sua-chave-aqui"

# Faça o deploy
fly deploy
```

---

## 🔗 Links

- 🌐 **Site Oficial:** [https://fydelistech-blog.fly.dev/](https://fydelistech-blog.fly.dev/)
- 🐙 **GitHub:** [github.com/fydelis2025](https://github.com/fydelis2025)
- 📝 **Blogger:** FydelisTechOS no Blogger
- 🐛 **Projeto FydelisSec Toolkit:** [github.com/fydelis2025/Pentest](https://github.com/fydelis2025/Pentest)

---

## ✍️ Autor

**Adiel Santos Fontes / FydelisTechOS**
Salvador, Bahia — Brasil 🇧🇷

---

> 
> *"Construindo soluções práticas do zero, em Assembly e C, sem dependências externas."*
