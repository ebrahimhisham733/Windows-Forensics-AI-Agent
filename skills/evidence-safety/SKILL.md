
# Evidence Safety Skill

## Purpose
Protect the integrity of digital forensic evidence.

## Rules
1. Always work on copies of the original evidence.
2. Never modify, move, rename, or delete original evidence.
3. Calculate SHA256 hashes before and after processing.
4. Compare hashes to verify evidence integrity.
5. Store analysis results only in the output folder.
6. Record the source path of every artifact.
7. Never claim that evidence is unchanged without checking its hash.

## Expected Behavior
Before investigating evidence, check that the required working files exist.
Do not perform destructive operations on evidence.
