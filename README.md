
# Windows Forensics AI Agent

## Project Overview

This project is a small Python AI agent designed to investigate Windows forensic evidence using Eric Zimmerman forensic tools.

The agent uses Groq AI to analyze Prefetch, MFT, and Windows Registry artifacts and generate investigation findings.

## Dataset

The project uses the NIST CFReDS Hacking Case forensic image.

Dataset link:
https://cfreds-archive.nist.gov/Hacking_Case.html

The following forensic artifacts were extracted:

- Prefetch files
- $MFT
- NTUSER.DAT
- SYSTEM
- SOFTWARE

## Tools Used

- Python 3.10
- Groq API
- PECmd
- MFTECmd
- RECmd
- python-dotenv
- OpenAI Python library

## Project Structure

```text
Windows_Forensics_AI_Agent/
│
├── agent.py
├── tools_functions.py
├── requirements.txt
├── .env
├── README.md
├── findings.json
├── report.md
│
├── evidence_original/
│
├── evidence_working/
│   └── extracted/
│       ├── Prefetch/
│       ├── MFT/
│       └── Registry/
│
├── tools/
│   ├── PECmd/
│   ├── MFTECmd/
│   └── RECmd/
│
├── output/
│   ├── PECmd/
│   ├── MFTECmd/
│   ├── RECmd/
│   └── Agent/
│
└── skills/
    ├── evidence-safety/
    │   └── SKILL.md
    ├── program-execution/
    │   └── SKILL.md
    ├── persistence-and-usb/
    │   └── SKILL.md
    └── report-writing/
        └── SKILL.md
```

## Installation

Install the required Python packages:

```bash
pip install -r requirements.txt
```

Create a `.env` file in the project root:

```env
GROQ_API_KEY=your_api_key_here
GROQ_MODEL=openai/gpt-oss-120b
```

Do not share or upload your API key.

## Running the Agent

Open a terminal in the project directory and execute:

```bash
python agent.py
```

The agent accepts investigation questions through the terminal.

Type `exit` to close the program.

## Example Questions

Analyze the Prefetch evidence using PECmd.

Analyze the MFT evidence using MFTECmd.

Analyze the Registry evidence using RECmd.

Save a finding about a specific forensic artifact.

## Findings and Report

- `findings.json` stores investigation findings with their evidence sources and CSV row numbers.
- `report.md` contains the generated investigation report.

## Evidence Safety

The project maintains separate original and working evidence folders.

The original evidence is preserved. Analysis is performed using working copies.

## Forensic Skills

The agent uses four SKILL.md playbooks:

1. Evidence Safety
2. Program Execution
3. Persistence and USB
4. Report Writing

These playbooks guide the agent during forensic analysis and reporting.

## Limitations

The agent assists with forensic analysis but does not replace human verification.

Findings must be interpreted in the context of the available evidence.
