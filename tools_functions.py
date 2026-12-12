
import csv
import json
import subprocess
import io
import re
from pathlib import Path

# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

BASE = Path(__file__).resolve().parent

PREFETCH_DIR = BASE / "evidence_working" / "extracted" / "Prefetch"
MFT_FILE = BASE / "evidence_working" / "extracted" / "MFT" / "$MFT"
REGISTRY_DIR = BASE / "evidence_working" / "extracted" / "Registry"

OUTPUT = BASE / "output"
PE_OUTPUT = OUTPUT / "PECmd"
MFT_OUTPUT = OUTPUT / "MFTECmd"
RE_OUTPUT = OUTPUT / "RECmd"

FINDINGS_FILE = BASE / "findings.json"

MAX_RECORDS = 5


# ==================================================
# 2. ROW NUMBER NORMALIZATION
# ==================================================

def normalize_row_number(value):
    """
    Extract the first valid CSV row number from an integer,
    string, list, or tuple.

    Example:
    "12180, 12181, 12182" becomes 12180.
    """

    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid row number: {value!r}")

    if isinstance(value, (list, tuple)):
        if not value:
            raise ValueError("Row number list is empty.")
        return normalize_row_number(value[0])

    if isinstance(value, int):
        row_number = value

    elif isinstance(value, float):
        if not value.is_integer():
            raise ValueError(f"Invalid row number: {value!r}")
        row_number = int(value)

    else:
        match = re.search(r"\d+", str(value))

        if not match:
            raise ValueError(f"Invalid row number: {value!r}")

        row_number = int(match.group(0))

    if row_number < 2:
        raise ValueError("Invalid CSV row number.")

    return row_number


# ==================================================
# 3. FIND AND RUN FORENSIC EXECUTABLES
# ==================================================

def find_executable(name):

    matches = list((BASE / "tools").rglob(name))

    if not matches:
        raise FileNotFoundError(
            f"{name} was not found in the tools folder."
        )

    return matches[0]


def run_command(command):

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        cwd=str(BASE)
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Tool execution failed:\n"
            f"{result.stdout}\n{result.stderr}"
        )

    return result.stdout


# ==================================================
# 4. READ CSV RESULTS
# ==================================================

def read_csv_results(
    csv_file,
    limit=MAX_RECORDS,
    filter_function=None
):

    results = []

    if not csv_file.exists():
        raise FileNotFoundError(
            f"CSV file not found: {csv_file}"
        )

    raw_data = csv_file.read_bytes()

    if raw_data.startswith(b"\xff\xfe"):
        encoding = "utf-16-le"
    elif raw_data.startswith(b"\xfe\xff"):
        encoding = "utf-16-be"
    else:
        encoding = "utf-8-sig"

    content = raw_data.decode(
        encoding,
        errors="replace"
    )

    content = content.replace("\x00", "")

    reader = csv.DictReader(io.StringIO(content))

    for row_number, row in enumerate(reader, start=2):

        if not any(value for value in row.values() if value):
            continue

        if filter_function and not filter_function(row):
            continue

        results.append({
            "source_file": str(csv_file.relative_to(BASE)),
            "row_number": row_number,
            "data": row
        })

        if len(results) >= limit:
            break

    return results


def keep_fields(results, fields):

    for item in results:

        original_data = item["data"]

        item["data"] = {
            field: original_data.get(field, "")
            for field in fields
        }

    return results


# ==================================================
# 5. PREFETCH ANALYSIS - PECMD
# ==================================================

def run_pecmd():

    PE_OUTPUT.mkdir(parents=True, exist_ok=True)

    executable = find_executable("PECmd.exe")

    command = [
        str(executable),
        "-d", str(PREFETCH_DIR),
        "--csv", str(PE_OUTPUT),
        "--csvf", "Prefetch_Results.csv",
        "-q"
    ]

    run_command(command)

    csv_file = PE_OUTPUT / "Prefetch_Results.csv"

    def relevant_prefetch(row):

        name = row.get("ExecutableName", "").upper()
        path = row.get("FullPath", "").upper()

        interesting_names = [
            "CAIN",
            "30.EXE",
            "123WASP",
            "A32-19",
            "CMD.EXE"
        ]

        return (
            any(item in name for item in interesting_names)
            or "\\TEMP\\" in path
            or "\\APPDATA\\" in path
        )

    results = read_csv_results(
        csv_file,
        limit=MAX_RECORDS,
        filter_function=relevant_prefetch
    )

    if not results:
        results = read_csv_results(
            csv_file,
            limit=MAX_RECORDS
        )

    return keep_fields(
        results,
        [
            "ExecutableName",
            "FullPath",
            "RunCount",
            "LastRun",
            "PathValidated"
        ]
    )


# ==================================================
# 6. MFT ANALYSIS - MFTECMD
# ==================================================

def run_mftecmd():

    MFT_OUTPUT.mkdir(parents=True, exist_ok=True)

    executable = find_executable("MFTECmd.exe")

    command = [
        str(executable),
        "-f", str(MFT_FILE),
        "--csv", str(MFT_OUTPUT),
        "--csvf", "MFT_Results.csv"
    ]

    run_command(command)

    csv_file = MFT_OUTPUT / "MFT_Results.csv"

    # Read enough records to locate relevant MFT entries.
    all_results = read_csv_results(
        csv_file,
        limit=100000
    )

    inactive_wbem = []
    other_inactive = []
    other_wbem = []
    executable_files = []

    for record in all_results:

        data = record.get("data", {})

        filename = data.get("FileName", "").upper()
        in_use = data.get("InUse", "").strip().lower()
        parent = data.get("ParentPath", "").lower()

        is_wbem = (
            "wbem" in parent
            and "repository" in parent
        )

        if is_wbem and in_use == "false":
            inactive_wbem.append(record)

        elif in_use == "false":
            other_inactive.append(record)

        elif is_wbem:
            other_wbem.append(record)

        elif filename.endswith(".EXE"):
            executable_files.append(record)

    # Prioritize inactive WBEM Repository records.
    selected = (
        inactive_wbem[:10]
        + other_inactive[:5]
        + other_wbem[:5]
        + executable_files[:5]
    )[:20]

    results = []

    for record in selected:

        data = record.get("data", {})

        results.append({
            "source_file": record.get("source_file"),
            "row_number": record.get("row_number"),
            "data": {
                "EntryNumber": data.get("EntryNumber", ""),
                "FileName": data.get("FileName", ""),
                "ParentPath": data.get("ParentPath", ""),
                "InUse": data.get("InUse", ""),
                "LastModified": data.get("LastModified", ""),
                "Created0x10": data.get("Created0x10", ""),
                "Created0x30": data.get("Created0x30", "")
            }
        })

    return results


# ==================================================
# 7. REGISTRY ANALYSIS - RECMD
# ==================================================

def run_recmd():

    RE_OUTPUT.mkdir(parents=True, exist_ok=True)

    executable = find_executable("RECmd.exe")

    batch_file = (
        BASE / "tools" / "RECmd" / "RECmd" /
        "BatchExamples" / "DFIRBatch.reb"
    )

    command = [
        str(executable),
        "-d", str(REGISTRY_DIR),
        "--bn", str(batch_file),
        "--csv", str(RE_OUTPUT),
        "--csvf", "Registry_Results.csv",
        "--nl"
    ]

    run_command(command)

    priority_files = [
        "Registry_Results_USB.csv",
        "Registry_Results_Services.csv",
        "Registry_Results_MountedDevices.csv",
        "Registry_Results_DeviceClasses.csv",
        "Registry_Results_AppPaths.csv",
        "Registry_Results.csv"
    ]

    results = []

    for filename in priority_files:

        matching_files = list(RE_OUTPUT.rglob(filename))

        if not matching_files:
            continue

        csv_file = max(
            matching_files,
            key=lambda path: path.stat().st_mtime
        )

        remaining = MAX_RECORDS - len(results)

        if remaining <= 0:
            break

        def relevant_registry(row):

            value_name = row.get("ValueName", "").lower()
            value_data = row.get("ValueData", "").lower()
            key_path = row.get("KeyPath", "").lower()

            return (
                "defaultusername" in value_name
                or "run" in key_path
                or "usb" in key_path
                or "temp" in value_data
                or "appdata" in value_data
            )

        selected = read_csv_results(
            csv_file,
            limit=remaining,
            filter_function=relevant_registry
        )

        results.extend(selected)

    if not results:

        for filename in priority_files:

            matching_files = list(RE_OUTPUT.rglob(filename))

            if matching_files:

                csv_file = max(
                    matching_files,
                    key=lambda path: path.stat().st_mtime
                )

                results = read_csv_results(
                    csv_file,
                    limit=MAX_RECORDS
                )

                if results:
                    break

    return keep_fields(
        results[:MAX_RECORDS],
        [
            "Hive",
            "KeyPath",
            "ValueName",
            "ValueData",
            "LastWriteTimestamp",
            "Deleted",
            "Name",
            "ImagePath",
            "StartMode",
            "ServiceType"
        ]
    )


# ==================================================
# 8. SAVE FORENSIC FINDINGS
# ==================================================

def save_finding(
    title,
    description,
    source_file,
    row_number,
    tool
):

    # Normalize the row number safely.
    row_number = normalize_row_number(row_number)

    if not title or not description or not source_file:
        raise ValueError(
            "Finding title, description and source are required."
        )

    source_path = (BASE / source_file).resolve()

    if not source_path.is_relative_to(BASE.resolve()):
        raise ValueError(
            "Source must be inside the project folder."
        )

    if not source_path.is_file():
        raise FileNotFoundError(
            f"Finding source does not exist: {source_file}"
        )

    # Detect CSV encoding.
    raw_data = source_path.read_bytes()

    if (
        raw_data.startswith(b"\xff\xfe")
        or raw_data.startswith(b"\xfe\xff")
    ):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig"

    content = raw_data.decode(
        encoding,
        errors="replace"
    )

    content = content.replace("\x00", "")

    reader = csv.reader(io.StringIO(content))

    actual_rows = sum(1 for _ in reader)

    if row_number > actual_rows:
        raise ValueError(
            f"CSV row {row_number} does not exist. "
            f"CSV contains {actual_rows} rows."
        )

    # Load existing findings.
    if FINDINGS_FILE.exists():

        with FINDINGS_FILE.open(
            "r",
            encoding="utf-8"
        ) as file:
            content_data = json.load(file)

    else:
        content_data = {"findings": []}

    if "findings" not in content_data:
        content_data["findings"] = []

    # Prevent duplicate findings.
    for existing in content_data["findings"]:

        try:
            existing_row = normalize_row_number(
                existing.get("row_number")
            )
        except (ValueError, TypeError):
            continue

        if (
            existing.get("title") == title
            and existing.get("source_file") == source_file
            and existing_row == row_number
        ):
            return existing

    finding = {
        "id": len(content_data["findings"]) + 1,
        "title": title,
        "description": description,
        "source_file": source_file,
        "row_number": row_number,
        "tool": tool
    }

    content_data["findings"].append(finding)

    with FINDINGS_FILE.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            content_data,
            file,
            indent=4,
            ensure_ascii=False
        )

    return finding