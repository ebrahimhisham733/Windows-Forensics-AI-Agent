
import os
import json
from pathlib import Path

from dotenv import load_dotenv
from openai import OpenAI

from tools_functions import (
    run_pecmd,
    run_mftecmd,
    run_recmd,
    save_finding,
    normalize_row_number
)


# ==================================================
# 1. CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

API_KEY = os.getenv("GROQ_API_KEY")
MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

if not API_KEY:
    raise ValueError(
        "GROQ_API_KEY is missing. Check your .env file."
    )

client = OpenAI(
    api_key=API_KEY,
    base_url="https://api.groq.com/openai/v1"
)


# ==================================================
# 2. LOAD SKILLS
# ==================================================

def load_skills():

    skill_paths = [
        BASE_DIR / "skills/evidence-safety/SKILL.md",
        BASE_DIR / "skills/program-execution/SKILL.md",
        BASE_DIR / "skills/persistence-and-usb/SKILL.md",
        BASE_DIR / "skills/report-writing/SKILL.md"
    ]

    content = []

    for path in skill_paths:

        if path.exists():

            content.append(
                f"\n--- {path.parent.name} ---\n"
                + path.read_text(encoding="utf-8")
            )

        else:
            print(f"Warning: Missing skill: {path}")

    return "\n".join(content)


SKILLS = load_skills()


# ==================================================
# 3. SYSTEM PROMPT
# ==================================================

SYSTEM_PROMPT = """
You are a Windows Digital Forensics AI Agent.

You investigate Windows evidence using Eric Zimmerman tools.

Rules:
1. Use only working evidence and analysis outputs.
2. Never modify original evidence.
3. Use PECmd for Prefetch.
4. Use MFTECmd for MFT.
5. Use RECmd for Registry.
6. Never invent findings or source row numbers.
7. Every finding must have a source file and CSV row.
8. Separate artifact observations from interpretations.
9. Never claim that an artifact proves malicious activity
   unless the evidence supports that conclusion.
10. Explain results simply and accurately.
11. Use the exact source_file and row_number returned by
    the forensic tools.
12. When multiple records belong to one finding, describe
    all their row numbers in the description. For the
    save_finding source row_number, use the first exact
    CSV row number only.
13. Do not combine multiple row numbers into an invented
    source reference.

For MFT analysis:
- InUse=False means the MFT record is not currently in use.
- It may be associated with a deleted or inactive file record.
- Do not claim that this proves malicious deletion.
- Report the exact CSV row numbers returned by MFTECmd.

Available forensic playbooks:

""" + SKILLS


# ==================================================
# 4. AI TOOL DEFINITIONS
# ==================================================

TOOLS = [

    {
        "type": "function",
        "function": {
            "name": "run_pecmd",
            "description": (
                "Run PECmd and return useful Prefetch records."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },

    {
        "type": "function",
        "function": {
            "name": "run_mftecmd",
            "description": (
                "Run MFTECmd and return useful MFT records, "
                "including inactive WBEM Repository records."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },

    {
        "type": "function",
        "function": {
            "name": "run_recmd",
            "description": (
                "Run RECmd and return useful Registry records."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            }
        }
    },

    {
        "type": "function",
        "function": {
            "name": "save_finding",
            "description": (
                "Save one forensic finding with its source file "
                "and one exact CSV row number. If multiple rows "
                "are relevant, put all rows in the description "
                "and use the first row as row_number."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {
                        "type": "string"
                    },
                    "description": {
                        "type": "string"
                    },
                    "source_file": {
                        "type": "string"
                    },
                    "row_number": {
                        "type": "string"
                    },
                    "tool": {
                        "type": "string"
                    }
                },
                "required": [
                    "title",
                    "description",
                    "source_file",
                    "row_number",
                    "tool"
                ],
                "additionalProperties": False
            }
        }
    }

]


# ==================================================
# 5. PYTHON TOOL CONNECTIONS
# ==================================================

AVAILABLE_FUNCTIONS = {
    "run_pecmd": run_pecmd,
    "run_mftecmd": run_mftecmd,
    "run_recmd": run_recmd,
    "save_finding": save_finding
}


def execute_tool(name, arguments):

    if name not in AVAILABLE_FUNCTIONS:
        return {
            "status": "error",
            "error": "Unknown tool"
        }

    try:

        if name == "save_finding":

            # Convert values such as
            # "12180, 12181, 12182" to integer 12180.
            arguments["row_number"] = normalize_row_number(
                arguments.get("row_number")
            )

        result = AVAILABLE_FUNCTIONS[name](**arguments)

        return {
            "status": "success",
            "result": result
        }

    except Exception as error:

        return {
            "status": "error",
            "error": str(error)
        }


# ==================================================
# 6. REPORT GENERATION
# ==================================================

def write_report(answer):

    findings_path = BASE_DIR / "findings.json"
    report_path = BASE_DIR / "report.md"

    if findings_path.exists():

        data = json.loads(
            findings_path.read_text(encoding="utf-8")
        )

    else:
        data = {"findings": []}

    findings = data.get("findings", [])

    report = f"""# Windows Digital Forensics Investigation Report

## 1. Overview

Generated by the Windows Forensics AI Agent.

## 2. Investigation Results

{answer}

## 3. Saved Findings

"""

    if findings:

        for number, finding in enumerate(findings, start=1):

            report += f"""
### Finding {number}: {finding.get('title', 'Untitled')}

- **Description:** {finding.get('description', '')}
- **Source file:** {finding.get('source_file', '')}
- **CSV row:** {finding.get('row_number', '')}
- **Tool:** {finding.get('tool', '')}

"""

    else:
        report += "No findings saved yet.\n"

    report += """
## 4. Limitations

Findings are based on the available forensic artifacts.
An artifact alone does not necessarily establish malicious intent
or identify the person responsible.

## 5. Conclusion

The results should be verified and interpreted by a human investigator.
"""

    report_path.write_text(
        report,
        encoding="utf-8"
    )

    print(f"\nReport saved to: {report_path}")


# ==================================================
# 7. MAIN AGENT
# ==================================================

def ask_agent(question):

    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPT
        },
        {
            "role": "user",
            "content": question
        }
    ]

    MAX_ITERATIONS = 5

    for iteration in range(MAX_ITERATIONS):

        response = client.chat.completions.create(
            model=MODEL,
            messages=messages,
            tools=TOOLS,
            tool_choice="auto"
        )

        message = response.choices[0].message

        if not message.tool_calls:

            answer = (
                message.content
                or "No response from the agent."
            )

            write_report(answer)

            return answer

        messages.append(message)

        for tool_call in message.tool_calls:

            name = tool_call.function.name

            arguments = json.loads(
                tool_call.function.arguments
            )

            print(
                f"\n[Agent is using tool: {name}]"
            )

            result = execute_tool(name, arguments)

            messages.append({
                "role": "tool",
                "tool_call_id": tool_call.id,
                "content": json.dumps(
                    result,
                    default=str
                )
            })

            # Handle finding saving directly in Python.
            if name == "save_finding":

                if result.get("status") == "success":

                    finding = result["result"]

                    answer = (
                        "Finding saved successfully.\n\n"
                        f"Title: {finding.get('title', '')}\n"
                        f"Description: {finding.get('description', '')}\n"
                        f"Source: {finding.get('source_file', '')}\n"
                        f"CSV row: {finding.get('row_number', '')}\n"
                        f"Tool: {finding.get('tool', '')}"
                    )

                else:

                    answer = (
                        "The finding could not be saved: "
                        + result.get(
                            "error",
                            "Unknown error"
                        )
                    )

                write_report(answer)

                return answer

    answer = (
        "The agent reached its tool-call limit. "
        "Please ask a more specific investigation question."
    )

    write_report(answer)

    return answer


# ==================================================
# 8. START PROGRAM
# ==================================================

if __name__ == "__main__":

    print("=" * 55)
    print("       WINDOWS FORENSICS AI AGENT")
    print("=" * 55)

    print("Type 'exit' to close the agent.")

    while True:

        question = input("\nYou: ").strip()

        if question.lower() in ["exit", "quit"]:

            print("Agent closed.")
            break

        if not question:
            continue

        try:

            answer = ask_agent(question)

            print("\nAI Agent:")
            print(answer)

        except Exception as error:

            print("\nError:", error)