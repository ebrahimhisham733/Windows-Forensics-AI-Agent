
# Program Execution Skill

## Purpose
Investigate Windows program execution and file activity.

## PECmd
1. Analyze Windows Prefetch files using PECmd.
2. Identify executable names and execution information.
3. Examine available execution timestamps and run counts.
4. Do not assume that a program was malicious simply because it executed.

## MFTECmd
1. Analyze the NTFS Master File Table using MFTECmd.
2. Examine file names, paths, and available timestamps.
3. Identify potentially relevant file activity.
4. Distinguish file metadata from proof of program execution.

## Reporting
Every finding must include:
- A clear title.
- An evidence-based description.
- The source CSV filename.
- The exact CSV row number.
- The forensic tool used.

Never invent timestamps or activity.
