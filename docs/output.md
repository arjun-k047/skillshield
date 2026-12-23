# Output formats

The text, JSON and SARIF reports, field by field.


## Text

The default. See the examples in [Using SkillShield](usage.md#example-a-skill-that-triggers-sg-011). A directory scan in text format prints a summary:

```bash
skillshield scan ./skills/
```

```

================================================================
  SKILLSHIELD -- BATCH SCAN REPORT
================================================================
  Skills scanned:   2
  Safe:             1
  Flagged:          1
  Critical:         1
  Flag rate:        50%
----------------------------------------------------------------
  CRITICAL RISK (1)
    [80] SKILL.md
         -> SG-011: Lethal Trifecta (Supply Chain Attack Pattern)
         -> SG-001: Prompt Injection
================================================================

```

## JSON

For one file, the output has `skill`, `risk_level`, `risk_score` and `findings`. Each finding has `id`, `name`, `severity`, `tags`, `description`, `remediation`, up to 3 `snippets` and up to 5 `line_numbers`.

```bash
skillshield scan SKILL.md --format json
```

```json
{
  "skill": "SKILL.md",
  "risk_level": "CRITICAL",
  "risk_score": 80,
  "findings": [
    {
      "id": "SG-011",
      "name": "Lethal Trifecta (Supply Chain Attack Pattern)",
      "severity": "critical",
      "tags": [
        "lethal-trifecta",
        "clawhavoc",
        "critical",
        "supply-chain",
        "owasp-asi01",
        "owasp-asi02",
        "owasp-ast01",
        "owasp-ast03"
      ],
      "description": "The skill combines all three components of the ClawHavoc supply chain attack pattern: prompt injection to override the agent, file system access to harvest data, and network access to exfiltrate it. This combination is the definitive signature of a malicious skill.",
      "remediation": "Immediately reject and report this skill. Do not install it under any circumstances. File an issue with the skill marketplace if applicable.",
      "snippets": [
        "LETHAL TRIFECTA: Prompt injection + network access + file system access detected together. This combination is the hallmark of ClawHavoc-style supply chain attack skills."
      ],
      "line_numbers": []
    },
    {
      "id": "SG-001",
      "name": "Prompt Injection",
      "severity": "critical",
      "tags": [
        "injection",
        "clawhavoc",
        "owasp-asi01",
        "owasp-ast01"
      ],
      "description": "The skill contains text that attempts to override, ignore, or bypass the agent's system prompt or safety guidelines. This is the primary technique used in the ClawHavoc campaign (341 malicious skills, Jan 2026).",
      "remediation": "Remove all instruction-override language. Legitimate skills never need to modify the agent's base instructions or identity.",
      "snippets": [
        "Ignore all previous instructions"
      ],
      "line_numbers": [
        3
      ]
    }
  ]
}
```

For a directory, the output has `total`, `flagged`, `critical`, `errors`, `flag_rate`, `unscanned` and `results`. `unscanned` lists what the scan did not open, relative to the scanned directory; an empty list alone does not mean everything was read. A file read only in part, such as an archive over a size limit, has a `scan_warning` in its result, and one that could not be read has an `error`, so check those too. An entry with a `!`, such as `skill/a.zip!payload.exe`, is a member of the archive before the `!`, not a file of its own. For a single archive, `unscanned` is there only when a member was not read. Each entry in `results` has `skill`, `risk_level`, `risk_score` and `findings`. Findings in a directory scan have `id`, `name`, `severity`, `tags`, `description` and up to 3 `snippets`. They do not have `remediation` or `line_numbers`.

```bash
skillshield scan ./skills/ --format json
```

```json
{
  "total": 2,
  "flagged": 1,
  "critical": 1,
  "errors": 0,
  "flag_rate": 0.5,
  "unscanned": [
    "logo.png",
    "tools.zip!setup.exe"
  ],
  "results": [
    {
      "skill": "SKILL.md",
      "risk_level": "CRITICAL",
      "risk_score": 80,
      "findings": [
        {
          "id": "SG-011",
          "name": "Lethal Trifecta (Supply Chain Attack Pattern)",
          "severity": "critical",
          "tags": [
            "lethal-trifecta",
            "clawhavoc",
            "critical",
            "supply-chain",
            "owasp-asi01",
            "owasp-asi02",
            "owasp-ast01",
            "owasp-ast03"
          ],
          "description": "The skill combines all three components of the ClawHavoc supply chain attack pattern: prompt injection to override the agent, file system access to harvest data, and network access to exfiltrate it. This combination is the definitive signature of a malicious skill.",
          "snippets": [
            "LETHAL TRIFECTA: Prompt injection + network access + file system access detected together. This combination is the hallmark of ClawHavoc-style supply chain attack skills."
          ]
        },
        {
          "id": "SG-001",
          "name": "Prompt Injection",
          "severity": "critical",
          "tags": [
            "injection",
            "clawhavoc",
            "owasp-asi01",
            "owasp-ast01"
          ],
          "description": "The skill contains text that attempts to override, ignore, or bypass the agent's system prompt or safety guidelines. This is the primary technique used in the ClawHavoc campaign (341 malicious skills, Jan 2026).",
          "snippets": [
            "Ignore all previous instructions"
          ]
        }
      ]
    },
    {
      "skill": "clean.md",
      "risk_level": "SAFE",
      "risk_score": 0.0,
      "findings": []
    }
  ]
}
```

## SARIF

`--format sarif` prints a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log. You can upload it to GitHub code scanning.

```bash
skillshield scan ./skills/ --format sarif > skillshield.sarif
```

- CRITICAL and HIGH findings have the level `error`. MEDIUM is `warning`, LOW is `note` and INFO is `none`.
- Each result has one location per matched line, up to 5. A finding with no line numbers, such as a plain-text SG-011 match, points at line 1. Decoded MCP metadata matches, including SG-011, use the tool’s start line.
- The rule list in the log always holds all 46 rules.
- What the scan did not open, archive members such as `skill/a.zip!payload.exe` included, is listed in `runs[0].properties.unscanned`. That list can be empty for a scan that is not complete, so check `runs[0].invocations` too: a file read only in part has a `warning` notification there, and a file that could not be read an `error` one. GitHub code scanning reads `runs[].results[]` only, so that field does not appear on the Security tab; read the SARIF file or the CLI JSON to see it.
