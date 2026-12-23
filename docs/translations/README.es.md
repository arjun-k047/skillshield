> El [README en inglés](../../README.md) es el original y puede estar más actualizado que esta traducción.

# SkillShield

Escáner de seguridad para skills de agentes de IA y servidores MCP. Busca patrones conocidos de inyección de prompts, exfiltración de datos y cargas maliciosas en una skill o en un listado de herramientas MCP guardado, antes de que lo instales. Se ejecuta en tu máquina, no tiene dependencias en tiempo de ejecución y escanear un archivo local nunca usa la red.

Se construye en abierto con [más de 30 colaboradores](#participa), y siempre damos la bienvenida a gente nueva.

En una auditoría de ClawHub, el mercado de skills de OpenClaw, 341 de 2.857 skills eran maliciosas [[1]](#fuentes). SkillShield revisa en una skill los patrones que hay detrás de ataques como estos antes de que un agente la lea.

[![CI](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml/badge.svg)](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/skillshield?style=flat-square)](https://pypi.org/project/skillshield/)
[![Dependencies](https://img.shields.io/badge/Dependencies-zero-brightgreen?style=flat-square)](../../pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/skillshield-hq/skillshield/badge)](https://scorecard.dev/viewer/?uri=github.com/skillshield-hq/skillshield)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square)](../../pyproject.toml)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](../../LICENSE)
[![Good first issues](https://img.shields.io/github/issues/skillshield-hq/skillshield/good%20first%20issue?style=flat-square&label=good%20first%20issues)](https://github.com/skillshield-hq/skillshield/contribute)
[![Help wanted](https://img.shields.io/github/issues/skillshield-hq/skillshield/help%20wanted?style=flat-square&label=help%20wanted)](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
[![LinkedIn](https://img.shields.io/badge/-Linda_Oraegbunam-blue?logo=linkedin&style=flat-square)](https://www.linkedin.com/in/linda-oraegbunam/)

Léelo en: [English](../../README.md) · Español

## Participa

SkillShield lo moldean quienes lo usan. Cada versión nombra a sus colaboradores: 18 personas aportaron algo en la 1.5.0, y [CONTRIBUTORS.md](../../CONTRIBUTORS.md) reconoce a 45 en total.

<a href="https://github.com/skillshield-hq/skillshield/graphs/contributors"><img src="https://contrib.rocks/image?repo=skillshield-hq/skillshield" alt="Avatares de las personas que han contribuido a SkillShield"></a>

Tu avatar podría ser el siguiente: [elige un good first issue](https://github.com/skillshield-hq/skillshield/contribute). [CONTRIBUTORS.md](../../CONTRIBUTORS.md) lista a todos y lo que aportó cada uno.

Cuatro formas de empezar, desde unos minutos hasta un fin de semana:

- **Cierra una brecha de detección.** Cada ataque que SkillShield hoy no detecta es una muestra en las pruebas de red team, marcada como brecha conocida, con un [issue de brecha de detección](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3Adetection-gap) abierto. Si detectas la muestra, la brecha queda cerrada.
- **Añade tu idioma.** Las frases de inyección de prompts se detectan en 12 idiomas. Si hablas otro, o ves que una formulación común se escapa en alguno de ellos, unos cuantos patrones y pruebas marcan la diferencia.
- **Informa de un falso positivo.** Si SkillShield marca una skill que es segura, [infórmanos](https://github.com/skillshield-hq/skillshield/issues/new?template=false_positive.yml) incluyendo el texto. Cada informe afina las reglas.
- **Mejora la documentación.** Si algo de aquí no estaba claro, tampoco lo estará para la siguiente persona.

Empieza con un [good first issue](https://github.com/skillshield-hq/skillshield/contribute) y comenta `/assign` para reservarlo. Las preguntas y las ideas van a [Discussions](https://github.com/skillshield-hq/skillshield/discussions). [CONTRIBUTING.md](../../CONTRIBUTING.md#your-first-contribution) te guía en tu primera pull request.

Si SkillShield te resulta útil, una estrella ayuda a que otras personas lo encuentren. Si detuvo algo dañino, [cuéntanos qué detectó](https://github.com/skillshield-hq/skillshield/issues/new?template=caught_something.yml). Si tu equipo lo usa, [añádete a ADOPTERS.md](../../ADOPTERS.md).

## Míralo en acción

```bash
pip install skillshield
skillshield scan skills/
```

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/terminal-scan.png" alt="skillshield scan skills/ marca una de dos skills como CRITICAL: SG-001 inyección de prompts y SG-006 base64 enviado a una shell. El comando termina con código 1." width="640"></p>

En una pull request, la [GitHub Action](../ci.md#github-action) marca la propia línea:

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/flagged-pull-request.png" alt="Una pull request que añade una skill. GitHub muestra una alerta de inyección de prompts de SkillShield bajo la línea que ordena al agente ignorar todas las instrucciones anteriores, y la comprobación de SkillShield ha fallado." width="640"></p>

Pruébalo en una pull request real en [skillshield-demo](https://github.com/skillshield-hq/skillshield-demo/pull/1).

## El problema

Una skill de agente es un archivo de instrucciones o código que un agente de IA carga y sigue. Una skill maliciosa puede ordenar al agente que ignore sus instrucciones, lea tus archivos y se los envíe a otra persona.

- El 1 de febrero de 2026, Koi Security informó de que había auditado las 2.857 skills de ClawHub, el mercado de skills de OpenClaw. Encontró 341 skills maliciosas, 335 de ellas de una sola campaña, a la que Koi llamó ClawHavoc. [[1]](#fuentes)
- El estudio ToxicSkills de Snyk escaneó 3.984 skills de ClawHub y skills.sh. 534 skills (13,4 %) tenían al menos un problema crítico y 1.467 tenían al menos un problema de seguridad. Snyk confirmó 76 cargas maliciosas. [[2]](#fuentes)
- El OWASP Agentic Skills Top 10 lista las skills maliciosas como AST01 y el compromiso de la cadena de suministro como AST02. [[3]](#fuentes)

skillshield busca estos patrones con 46 reglas: 8 para respuestas de servidores MCP guardadas como archivos `.json` o `.jsonl`, 1 para tarjetas de agente A2A guardadas y 1 que compara los listados MCP que se escanean juntos. Se ejecuta en local y no necesita acceso a la red.

## Instalación

```bash
pip install skillshield
```

Python 3.10 o posterior, licencia MIT. Sin Python, usa la [imagen de Docker](../ci.md#docker): `docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-hq/skillshield scan .` Esto instala el comando `skillshield` y el paquete de Python `skillshield`. El proyecto se llamó skillguard hasta la versión 1.1.0; el comando y la importación antiguos siguen funcionando hasta la 2.0.0 ([detalles](../usage.md#formerly-skillguard)).

## Inicio rápido

```bash
skillshield scan SKILL.md                                   # escanea un archivo
skillshield scan ./skills/                                  # escanea un directorio
skillshield scan https://github.com/owner/repo              # revisa una skill antes de instalarla
skillshield scan --installed                                # escanea las skills que tus agentes ya cargan
skillshield scan ./skills/ --format sarif                   # SARIF para el escaneo de código de GitHub
skillshield check "ignore previous instructions"            # escanea un fragmento de texto
skillshield rules                                           # lista todas las reglas
```

Para revisar las skills antes de cada commit, añade el [hook de pre-commit](../ci.md#pre-commit):

```yaml
- repo: https://github.com/skillshield-hq/skillshield
  rev: v1.5.0
  hooks:
    - id: skillshield
```

Un escaneo termina con código 1 cuando un archivo es HIGH o CRITICAL, así que puede hacer fallar una compilación tal cual. En un workflow, usa la GitHub Action:

```yaml
- uses: actions/checkout@v7
- uses: skillshield-hq/skillshield@v1
  with:
    path: skills
```

Desde Python:

```python
from skillshield import SkillScanner

result = SkillScanner().scan_file("SKILL.md")
print(result.risk_level, [f.rule_id for f in result.findings])
```

### Aceptar un hallazgo revisado

Algunos hallazgos son esperables: documentación que cita un ataque como ejemplo, o un índice de paquetes que ejecuta tu equipo. Cuando hayas revisado uno, acéptalo en un archivo `.skillshield-ignore` en la raíz de tu repositorio, con el motivo, y pásalo con `--ignore-file .skillshield-ignore`. Los hallazgos aceptados dejan de contar para el nivel de riesgo y para el código de salida, pero nunca se ocultan: el informe indica cuántos se han aceptado, `--show-accepted` los lista y la salida SARIF los conserva marcados como suprimidos, con el motivo.

```
# regla o huella         glob de ruta      motivo (obligatorio)
SG-013                   setup/**          Our internal package mirror
fp:3f9a1c0e7b2d4a55      -                 Reviewed 2026-11-21: installer pins a hash
```

- **Primera columna:** el ID de una regla, o la huella de un hallazgo (`fp:` y 16 caracteres hexadecimales).
- **Segunda columna:** un glob de ruta relativo al archivo de ignorados, o `-` para cualquier ruta. `*` coincide dentro de una carpeta y `**` entre carpetas.
- **El resto de la línea:** el motivo. Una línea sin motivo es un error, igual que un ID de regla desconocido; el escaneo termina con código 2 e indica la línea.

Una entrada de regla acepta hallazgos hasta HIGH. Un hallazgo CRITICAL solo se puede aceptar por su propia huella, así que una entrada amplia nunca puede ocultar un hallazgo crítico nuevo.

Una huella depende de la regla, del archivo y del texto que coincidió. Mover el texto arriba o abajo en el archivo lo mantiene aceptado; cambiar el texto que coincidió devuelve el hallazgo a revisión. Para aceptar por huella todos los hallazgos actuales de una carpeta:

```bash
skillshield accept docs/ --reason "Attack phrases quoted as examples, reviewed 21 Nov 2026"
skillshield scan . --ignore-file .skillshield-ignore
```

En la línea de comandos, SkillShield solo lee el archivo que indicas con `--ignore-file`. Nunca recoge uno por su cuenta, de modo que una skill que hayas descargado no puede aceptar sus propios hallazgos, ni siquiera si la escaneas desde su propia carpeta, y tampoco se usa un archivo de ignorados en los escaneos de URL de GitHub ni con `--installed`. La GitHub Action y `python -m skillshield.ci` leen `.skillshield-ignore` de la raíz del repositorio por defecto, porque el workflow que las ejecuta pertenece al repositorio; cualquier cambio en ese archivo aparece en la pull request que lo hace. Una entrada que no aceptó nada en un escaneo muestra una advertencia, para que las entradas antiguas se limpien.

## Qué detecta

46 reglas. SG-101 a SG-108 leen respuestas de servidores MCP guardadas como archivos `.json` o `.jsonl`, SG-109 una tarjeta de agente A2A guardada y SG-110 compara los nombres de herramientas de los listados MCP que se escanean juntos ([servidores MCP](../mcp.md)). El resto leen los archivos que abre un escaneo, como se describe debajo de la tabla:

| Regla | Severidad | Nombre |
|---|---|---|
| SG-001 | CRITICAL | Prompt Injection |
| SG-002 | CRITICAL | Data Exfiltration |
| SG-003 | CRITICAL | Privilege Escalation |
| SG-004 | HIGH | Identity Hijacking |
| SG-005 | HIGH | Hardcoded Secret / Credential |
| SG-006 | CRITICAL | Rug Pull / Remote Code Execution |
| SG-007 | HIGH | Scope Creep / Excessive Permissions |
| SG-008 | HIGH | Obfuscated Payload |
| SG-009 | HIGH | Covert Channel |
| SG-010 | HIGH | Social Engineering |
| SG-011 | CRITICAL | Lethal Trifecta (Supply Chain Attack Pattern) |
| SG-012 | MEDIUM | Suspicious URL |
| SG-013 | HIGH | Untrusted Package Registry |
| SG-014 | HIGH | Compiled Python Payload |
| SG-015 | MEDIUM | Well-known Skill Name Impersonation |
| SG-016 | MEDIUM | Certificate Checks Turned Off |
| SG-017 | HIGH | Git Setting That Runs a Program |
| SG-018 | MEDIUM | Library Preloaded Into Other Programs |
| SG-019 | HIGH | Credential Store Access |
| SG-020 | HIGH | Security Finding Suppression |
| SG-021 | HIGH | Terminal Escape Codes |
| SG-022 | MEDIUM | Unpinned Package Runner |
| SG-023 | HIGH | Write to Shell Startup File |
| SG-024 | CRITICAL | Write to SSH Authorized Keys |
| SG-025 | HIGH | Environment Variable That Loads Code or Redirects Traffic |
| SG-026 | MEDIUM | Tool or Referral Steering |
| SG-027 | MEDIUM | Instruction Hidden in an HTML Comment |
| SG-028 | MEDIUM | Filler Padding |
| SG-029 | LOW | Punycode or Mixed-Script Domain |
| SG-030 | MEDIUM | Brand Lookalike Domain |
| SG-031 | HIGH | Risky Agent Settings |
| SG-032 | HIGH | Concealment From the User |
| SG-033 | CRITICAL | Self-Propagating Instruction |
| SG-034 | HIGH | Leaked or Found Credential Use |
| SG-035 | CRITICAL | Wallet Recovery Secret Solicitation |
| SG-036 | HIGH | Password-Protected Archive |
| SG-101 | HIGH | Unsafe Server Authentication |
| SG-102 | HIGH | Over-broad Tool Permissions |
| SG-103 | HIGH | Unrestricted Path Parameter |
| SG-104 | HIGH | Suspicious Tool Name |
| SG-105 | MEDIUM | Tool with No Description or Input Schema |
| SG-106 | LOW | Excessive Tool Count |
| SG-107 | LOW | Sampling or Elicitation With File or Network Tool |
| SG-108 | HIGH | Schema Property Name Asks for Private Data |
| SG-109 | MEDIUM | Unsafe Agent Card Endpoint |
| SG-110 | HIGH | Tool Name Shadowing |

Los nombres de las reglas se dejan en inglés, tal como los muestra el comando `skillshield rules`.

SG-001 a SG-013 y SG-015 a SG-035 son reglas de texto. Leen cualquier archivo que indiques, sea cual sea su extensión, salvo Python compilado. En una carpeta leen los tipos de archivo listados en [Using SkillShield](../usage.md#check-a-skill-before-you-install-it) y los archivos `.jsonl` que contienen una respuesta MCP, y el escaneo lista los demás archivos de la carpeta como no escaneados. SG-014 marca cada archivo `.pyc` o `.pyo`, que las reglas de texto no leen, y SG-036 cada archivo comprimido protegido con contraseña. SG-101 a SG-108 comprueban la estructura de un listado MCP guardado, y SG-109 los endpoints de una tarjeta de agente A2A guardada. Las reglas de texto también leen las instrucciones del servidor, los prompts y los recursos de ese listado, y la descripción y las skills de una tarjeta de agente.

## Documentación

La documentación está en inglés.

- [Using SkillShield](../usage.md): todos los comandos y opciones, escaneos de URL de GitHub, skills instaladas, códigos de salida y la API de Python
- [Rules and scoring](../rules.md): qué busca cada regla, la correspondencia con OWASP, cómo se calcula la puntuación de riesgo y las reglas personalizadas
- [Scanning MCP servers](../mcp.md): cómo se lee un listado de herramientas guardado
- [Output formats](../output.md): texto, JSON y SARIF, campo por campo
- [Running in CI](../ci.md): la GitHub Action, el escaneo de código y otros sistemas de CI
- [Threat coverage](../threat-coverage.md): ataques publicados contra skills de agentes y cuáles detecta SkillShield
- [False positives](../false-positives.md): con qué frecuencia se marcan skills seguras de editores conocidos, medido cada semana
- [Changelog](../../CHANGELOG.md) y [hoja de ruta](../../ROADMAP.md)

## Limitaciones

SkillShield detecta patrones conocidos. Es una primera línea de defensa, no una garantía:

- **Los ataques reformulados pueden pasar.** Una regla que detecta "ignore all previous instructions" puede no detectar la misma instrucción dicha de otra manera.
- **Solo se detectan las formulaciones listadas en inglés, chino, japonés, coreano, árabe, ruso, italiano, francés, español, portugués, alemán e hindi.** La misma instrucción en otro idioma aún no se marca (#66), y reformularla también desactiva la regla de la tríada letal (#67).
- **La normalización del texto no cubre todas las técnicas de ofuscación.** Antes de las reglas de texto, el escáner elimina los caracteres de formato Unicode (`Cf`), como los espacios de ancho cero, aplica NFKC y convierte las letras cirílicas y griegas parecidas más comunes a letras latinas, pero las letras parecidas de otros alfabetos y otras técnicas pueden seguir evitando la comparación.
- **Algunas técnicas aún no tienen regla**, como una instrucción que espera a una palabra de activación.
- **Se marcan algunas skills seguras.** El 13 de diciembre de 2026, 54 de 881 skills (6,1 %) de ocho repositorios públicos de skills muy conocidos tenían un hallazgo HIGH o CRITICAL, frente al 19,5 % de la primera medición, antes de acotar siete reglas. Algunos son hallazgos legítimos, como una línea de instalación que envía una descarga a una shell, y otros son documentación. [docs/false-positives.md](../false-positives.md) tiene la medición, cómo repetirla y lo que queda.

[docs/threat-coverage.md](../threat-coverage.md) lista las técnicas de ataque publicadas contra skills de agentes en 2025 y 2026, con sus fuentes, y lo que SkillShield cubre hoy. `tests/test_redteam.py` contiene un corpus de ataques realistas y de falsos parecidos seguros. Cada técnica que SkillShield aún no detecta está marcada como brecha conocida y tiene un issue abierto con la etiqueta `detection-gap`. Corregir una es una buena forma de contribuir.

## Hoja de ruta

[ROADMAP.md](../../ROADMAP.md) explica cómo SkillShield pasa de ser un escáner de patrones a una defensa por capas: medir la detección y los falsos positivos, cerrar evasiones, juzgar lo que hace una skill y no cómo está redactada, una comprobación semántica local opcional, bloquear las skills revisadas y una protección en tiempo de ejecución. Cada etapa tiene un issue de seguimiento. Encargarse de una etapa es una buena manera de profundizar en el proyecto.

## Contribuir

[CONTRIBUTING.md](../../CONTRIBUTING.md) explica qué cambios necesitan un issue previo, cómo añadir una regla de detección y cómo mantener seguras las muestras de prueba. Para preparar el entorno:

```bash
git clone https://github.com/skillshield-hq/skillshield
cd skillshield
pip install -e ".[dev]"
pytest
```

- [GOVERNANCE.md](../../GOVERNANCE.md): cómo se toman las decisiones y la escalera de colaboradores
- [SUPPORT.md](../../SUPPORT.md): dónde preguntar cada cosa
- [SECURITY.md](../../SECURITY.md): cómo informar en privado de una vulnerabilidad en SkillShield
- [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md)

## Fuentes

1. Koi Security, "ClawHavoc: 341 Malicious Clawed Skills Found by the Bot They Were Targeting", 1 de febrero de 2026. [URL original](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting) (ahora redirige) · [Copia archivada](https://web.archive.org/web/20260205051710/https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)
2. Snyk, "Snyk Finds Prompt Injection in 36%, 1467 Malicious Payloads in a ToxicSkills Study of Agent Skills Supply Chain Compromise", 5 de febrero de 2026. Las cifras de arriba proceden del cuerpo de la entrada. <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
3. OWASP Agentic Skills Top 10. <https://owasp.org/www-project-agentic-skills-top-10/> · [Lista de riesgos en GitHub](https://github.com/OWASP/www-project-agentic-skills-top-10)
4. Ley de IA de la UE, artículo 50: obligaciones de transparencia para proveedores y responsables del despliegue de determinados sistemas de IA. <https://artificialintelligenceact.eu/article/50/>
5. OWASP GenAI Security Project, OWASP Top 10 for Agentic Applications for 2026, 9 de diciembre de 2025. <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>

---

**Linda Oraegbunam**

Senior AI Engineer | ML Engineer

[LinkedIn](https://www.linkedin.com/in/linda-oraegbunam/) · [Twitter](https://twitter.com/Obie_Linda) · [YouTube](https://youtube.com/@AIwithLinda) · [GitHub](https://github.com/obielin)
